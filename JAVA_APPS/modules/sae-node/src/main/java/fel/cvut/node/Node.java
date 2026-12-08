package fel.cvut.node;

import fel.cvut.db.DB;
import fel.cvut.db.DatabaseConfig;
import fel.cvut.db.SqliteLogging;
import fel.cvut.db.RecordRetention;
import fel.cvut.node.interNodeCommunication.RmiManager;
import fel.cvut.node.interNodeCommunication.SaeNodes;
import fel.cvut.node.pairlock.PairLockLostException;
import fel.cvut.node.pairlock.PairLocks;
import fel.cvut.node.pairlock.PairOperation;
import fel.cvut.node.recordManager.AtomicRecordStateMap;
import fel.cvut.node.recordManager.ClientRecord;
import fel.cvut.node.recordManager.SharedKeyMaterialStore;
import fel.cvut.qkd.Qkd014Client;
import fel.cvut.qkd.Qkd014ClientException;
import fel.cvut.terminal.AppLogging;
import fel.cvut.se.EnvSecrets;
import fel.cvut.se.SeKemFill;
import fel.cvut.se.SeProvisionAck;
import fel.cvut.se.SeSessionBinding;
import fel.cvut.se.SeSessionUplink;
import fel.cvut.terminal.LocalOperatorConsole;
import fel.cvut.tls.HsmNodeTls;
import fel.cvut.tls.SoftwareTls;
import fel.cvut.tls.TlsStores;
import fel.cvut.usb.SeUsbLink;
import fel.cvut.usb.SeUsbTls;
import fel.cvut.utimaco.HsmAesGcm;
import fel.cvut.utimaco.Pqmi;
import com.zaxxer.hikari.HikariDataSource;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.file.Path;
import java.rmi.NotBoundException;
import java.rmi.RemoteException;
import java.sql.SQLException;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Main node orchestration class.
 *
 * <p>Starts and manages:
 * <ul>
 *   <li>RMI communication for inter-node calls</li>
 *   <li>QKD API access via {@link Qkd014Client}</li>
 *   <li>USB CDC for device {@code PROVISION} (TLS server on the serial stream)</li>
 * </ul>
 */
public class Node implements AutoCloseable {

    private static final Logger LOG = Logger.getLogger(Node.class.getName());
    private static final int PROVISION_TRANSFER_TIMEOUT_MS = 900_000;
    /** Short read used only to see whether the wipe line is already waiting. */
    private static final int WIPE_READY_PROBE_MS = 200;
    /**
     * Device already stored the keys, but the share could not be recorded as
     * {@code KEYS_AVAILABLE} on both SAEs under the operation's locks (commit or gap guard
     * failed). Any half-written row is an orphan the consistency check removes.
     */
    public static final String SHARE_NOT_CONSISTENT =
            "Device stored the keys, but the share could not be recorded on both SAEs. Provision both devices again.";
    /** Printed on the line after the 100% bar, once the share is consistent. */
    public static final String SHARE_SUCCESSFUL = "Share successful.";

    private final NodeRef selfRef;
    private final String tlsNodeId;
    private final Qkd014Client qkdClient;
    private final InputHandler inputHandler;
    private final LocalOperatorConsole operatorConsole;
    private final NodeCommands nodeCommands;
    private final AtomicRecordStateMap localRecordStateMap;
    private final SharedKeyMaterialStore sharedKeyMaterialStore;
    private final RmiManager rmiManager;
    private final RecordRetention recordRetention;
    private final PeerRecordSync peerRecordSync;
    private final PairLocks pairLocks;
    private final SeKemFill kemFill;
    private final ExecutorService executor;

    private Pqmi pqmi;
    private SSLContext tlsContext;
    private SSLContext deviceTlsContext;

    private volatile boolean running;

    /**
     * Creates a node instance without starting networking components.
     *
     * @param selfRef                local node reference
     * @param tlsNodeId              TLS identity used for RMI PQC context loading
     * @param qkdClient              QKD client for KME API access
     * @param localRecordStateMap    local record metadata map
     * @param sharedKeyMaterialStore encrypted shared-key material store
     * @param nodeCommands           RMI command implementation
     * @param rmiManager             RMI lifecycle manager
     * @param recordRetention        daily {@code client_record_state} purge
     */
    public Node(
            NodeRef selfRef,
            String tlsNodeId,
            Qkd014Client qkdClient,
            AtomicRecordStateMap localRecordStateMap,
            SharedKeyMaterialStore sharedKeyMaterialStore,
            NodeCommands nodeCommands,
            RmiManager rmiManager,
            RecordRetention recordRetention
    ) {
        this.selfRef = Objects.requireNonNull(selfRef, "selfRef must not be null");
        this.tlsNodeId = Objects.requireNonNull(tlsNodeId, "tlsNodeId must not be null");
        this.qkdClient = Objects.requireNonNull(qkdClient, "qkdClient must not be null");
        this.localRecordStateMap = Objects.requireNonNull(localRecordStateMap, "localRecordStateMap must not be null");
        this.sharedKeyMaterialStore = Objects.requireNonNull(
                sharedKeyMaterialStore,
                "sharedKeyMaterialStore must not be null"
        );
        this.nodeCommands = Objects.requireNonNull(nodeCommands, "nodeCommands must not be null");
        this.rmiManager = Objects.requireNonNull(rmiManager, "rmiManager must not be null");
        this.recordRetention = Objects.requireNonNull(recordRetention, "recordRetention must not be null");
        this.peerRecordSync = new PeerRecordSync(
                selfRef, localRecordStateMap, rmiManager, qkdClient, this::notifyOperator);
        this.pairLocks = new PairLocks(
                selfRef.getNodeId(), localRecordStateMap.registry(), rmiManager::connectBySaeId);
        this.kemFill = new SeKemFill();
        this.inputHandler = new InputHandler();
        this.operatorConsole = new LocalOperatorConsole();
        this.executor = Executors.newCachedThreadPool(newDaemonFactory("node-worker"));
    }

    /**
     * Starts RMI first, then the USB provision loop when CDC is enabled.
     * Uses {@link #usePqmi(Pqmi)} if already set (so QKD can share the same {@code Pqmi} config).
     */
    public synchronized void start() {
        if (running) {
            return;
        }

        try {
            if (pqmi == null) {
                pqmi = Pqmi.fromEnvironment();
            }
            tlsContext = HsmNodeTls.createContextForNode(pqmi, tlsNodeId);
            deviceTlsContext = HsmNodeTls.createContextForCommandServer(pqmi, tlsNodeId);
            new HsmAesGcm().requireSharedKey();
            requireOwnPin();

            rmiManager.start(nodeCommands, tlsContext);
            LOG.info("RMI bound to " + rmiManager.bindHost() + "; own leaf matches its SAE directory pin");
            running = true;
            if (usbConfigured()) {
                executor.submit(this::usbLoop);
            } else {
                LOG.info("USB provision disabled (USB_SERIAL_PORT none)");
            }
            recordRetention.start();
        } catch (Exception ex) {
            recordRetention.close();
            closeHsmResources();
            rmiManager.stop();
            running = false;
            throw new IllegalStateException("Failed to start node.", ex);
        }
    }

    /** Shares a {@code Pqmi} config handle (e.g. after QKD client setup). */
    public void usePqmi(Pqmi session) {
        this.pqmi = Objects.requireNonNull(session, "session");
    }

    /**
     * Indicates whether node services are currently running.
     *
     * @return true when started and not yet closed
     */
    public boolean isRunning() {
        return running;
    }

    /**
     * Exposes the QKD client used for KME REST API access.
     *
     * @return configured QKD client
     */
    public Qkd014Client getQkdClient() {
        return qkdClient;
    }

    /**
     * Returns local node reference.
     *
     * @return local node metadata
     */
    public NodeRef getSelfRef() {
        return selfRef;
    }

    /**
     * Returns TLS node identity used by this node.
     *
     * @return TLS node identifier
     */
    public String getTlsNodeId() {
        return tlsNodeId;
    }

    private void usbLoop() {
        UsbTarget target = currentUsbTarget();
        if (target == null) {
            return;
        }
        while (running && !Thread.currentThread().isInterrupted()) {
            try (SeUsbLink usb = SeUsbLink.open(target.serialPort(), target.baudRate())) {
                notifyOperator("Device found, waiting for uplink.");
                LOG.info("USB provision on " + usb.serialPortName());
                oneProvisionSession(usb);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (Exception ex) {
                tellOperator("USB provision session ended: " + explainFailure(ex));
            }
            if (!running) {
                return;
            }
            try {
                if (!operatorConsole.promptYesNo("Provision another device?")) {
                    LOG.info("USB provision stopped");
                    return;
                }
            } catch (Exception e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private void oneProvisionSession(SeUsbLink usb) {
        SeSessionBinding.HandshakeExporter exporter = new SeSessionBinding.HandshakeExporter();
        AtomicReference<SSLSocket> attached = new AtomicReference<>();
        boolean[] handshakeDone = {false};
        boolean outcomeReported = false;
        try {
            SeUsbTls.run(
                    usb,
                    deviceTlsContext,
                    "PROVISION",
                    true,
                    ssl -> {
                        ssl.setSoTimeout(100_000);
                        attached.set(ssl);
                        exporter.attach(ssl);
                    },
                    ssl -> {
                        handshakeDone[0] = true;
                        handleProvision(ssl, exporter.require());
                        return null;
                    }
            );
            outcomeReported = true;
        } catch (Exception ex) {
            if (!outcomeReported) {
                notifyOperator(provisionFailure(ex, handshakeDone[0]));
            }
            if (handshakeDone[0]) {
                logSocketFailure(ex);
            } else {
                LOG.warning("TLS command handshake aborted: " + explainFailure(ex));
            }
        } finally {
            exporter.detach(attached.get());
        }
    }

    private void handleProvision(SSLSocket socket, byte[] exporter) throws Exception {
        List<RmiManager.SaeNode> friendlySaeNodes = rmiManager.getKnownSaeNodes().stream()
                .filter(node -> node != null && !Objects.equals(node.pin(), selfRef.getNodeId()))
                .toList();
        InputHandler.OperatorSelection selection =
                inputHandler.handleInput(socket, exporter, friendlySaeNodes, operatorConsole);
        ProvisionSession.Outcome processResult;
        ProvisionSession session = provisionSession();
        while (true) {
            ClientRecord clientRecord = selection.clientRecord();
            SeSessionUplink uplink = selection.uplink();
            LOG.info("Created client record from LV uplink: " + clientRecord
                    + " (slotSize=" + uplink.slotSize()
                    + ", padCount=" + uplink.padCount()
                    + ", plainMax=" + uplink.plainMax()
                    + ", padPlainLen=" + clientRecord.getClientHeader().padPlainLen() + ")");
            processResult = session.process(clientRecord, uplink);
            if (!(processResult instanceof ProvisionSession.Outcome.Reselect)) {
                break;
            }
            selection = inputHandler.selectForUplink(uplink, friendlySaeNodes, operatorConsole);
        }
        ClientRecord clientRecord = selection.clientRecord();
        switch (processResult) {
            case ProvisionSession.Outcome.Generated generated ->
                    deliver(socket, generated.payload(), generated.delivery(), true);
            case ProvisionSession.Outcome.Existing existing ->
                    deliver(socket, existing.payload(), existing.delivery(), false);
            default -> {
                ClientRecord.ClientHeader header = clientRecord.getClientHeader();
                LOG.info(
                        "No payload sent to TLS client for hashes "
                                + header.clientHash1()
                                + " / "
                                + header.clientHash2()
                                + " and target SAE "
                                + header.saeId()
                );
                String msg = processResult instanceof ProvisionSession.Outcome.InProgress inProgress
                        ? inProgress.operatorMessage()
                        : "No keys were sent to the device.";
                notifyOperator(msg);
            }
        }
    }

    /**
     * Sends the payload while both pair locks are held and renewed. A lost lock aborts the
     * operation and closes the device session. After {@code SE_OK} the delivery writes the origin
     * row (new share) and runs the gap guard; only then is the share reported complete. Closing
     * an incomplete delivery deletes the peer row by token; the locks are released at the end
     * (remote first).
     */
    private void deliver(SSLSocket socket, byte[] payload, ProvisionSession.Delivery delivery, boolean newShare)
            throws Exception {
        try (delivery) {
            PairOperation operation = delivery.operation();
            operation.onAbort(() -> closeQuietly(socket));
            try {
                socket.setSoTimeout(PROVISION_TRANSFER_TIMEOUT_MS);
                waitForDeviceWipe(socket);
                LOG.info("Device Tropic wipe finished, sending LV downlink ("
                        + payload.length + " bytes)");
                notifyOperator("Sending keys to the device…");
                SeProvisionAck.writeTracking(
                        socket.getOutputStream(),
                        socket.getInputStream(),
                        payload,
                        kb -> notifyOperator(SeProvisionAck.downloadProgress(kb, payload.length)));
                SeProvisionAck.read(socket.getInputStream());
            } catch (IOException ex) {
                if (operation.isAborted()) {
                    throw new PairLockLostException(
                            PairLockLostException.ABORT_MESSAGE + " (" + operation.abortReason() + ")", ex);
                }
                throw ex;
            }
            boolean committed = true;
            try {
                delivery.afterDeviceAck();
            } catch (PairLockLostException | RemoteException | NotBoundException | RuntimeException ex) {
                committed = false;
                LOG.log(Level.WARNING, "Device acked provision, but the share was not completed: "
                        + explainFailure(ex), ex);
            }
            String status = afterDeviceAckStatus(newShare, committed, payload.length);
            if (committed) {
                LOG.info(status);
                notifyOperator(status);
            } else if (newShare) {
                tellOperator(status);
            } else {
                tellOperator(PairLockLostException.ABORT_MESSAGE);
            }
        }
    }

    private static void closeQuietly(SSLSocket socket) {
        try {
            socket.close();
        } catch (IOException ex) {
            LOG.fine("Closing the device socket after a lost pair lock failed: " + ex.getMessage());
        }
    }

    /**
     * Terminal text after the device ack ({@code SE_OK}). The device protocol has no message
     * after {@code SE_OK}, so this operator line is the "share complete" notification. A new
     * origin share prints the 100% line and {@link #SHARE_SUCCESSFUL} only when
     * {@code markedProvisioned} is true: the peer row and then the origin row are both
     * {@code KEYS_AVAILABLE} with the operation token and the gap guard renewed both locks.
     */
    public static String afterDeviceAckStatus(boolean newOriginShare, boolean markedProvisioned, long payloadLength) {
        if (newOriginShare && !markedProvisioned) {
            return SHARE_NOT_CONSISTENT;
        }
        return SeProvisionAck.downloadComplete(payloadLength) + "\n" + SHARE_SUCCESSFUL;
    }

    /**
     * Keys are already prepared. If the device has not sent {@code TROPIC_WIPE_FINISHED}
     * yet, tell the operator and block until the wipe line arrives.
     */
    private void waitForDeviceWipe(SSLSocket socket) throws IOException {
        socket.setSoTimeout(WIPE_READY_PROBE_MS);
        try {
            SeProvisionAck.awaitWipeFinished(socket.getInputStream());
        } catch (SocketTimeoutException ex) {
            notifyOperator("Waiting for device to finish wipe…");
            socket.setSoTimeout(PROVISION_TRANSFER_TIMEOUT_MS);
            SeProvisionAck.awaitWipeFinished(socket.getInputStream());
        } finally {
            socket.setSoTimeout(PROVISION_TRANSFER_TIMEOUT_MS);
        }
    }

    private void notifyOperator(String message) {
        try {
            operatorConsole.showMessage(message);
        } catch (Exception e) {
            LOG.warning("Failed to send status to operator: " + e.getMessage());
        }
    }

    /**
     * Operator text in {@code TERMINAL}. {@code FULL} already prints the WARNING line,
     * so the console is not given a second copy. The record is stored either way.
     */
    private void tellOperator(String message) {
        LOG.warning(message);
        if (AppLogging.mode() == AppLogging.Mode.TERMINAL) {
            notifyOperator(message);
        }
    }

    private ProvisionSession provisionSession() {
        return new ProvisionSession(
                selfRef.getNodeId(),
                new ProvisionSession.Records() {
                    @Override
                    public Optional<AtomicRecordStateMap.RecordMetadata> get(String clientHash1, String clientHash2) {
                        return localRecordStateMap.get(clientHash1, clientHash2);
                    }

                    @Override
                    public Optional<List<String>> readPayload(String clientHash1, String clientHash2)
                            throws IOException {
                        return sharedKeyMaterialStore.readPayload(clientHash1, clientHash2);
                    }
                },
                peerRecordSync,
                new ProvisionSession.Operator() {
                    @Override
                    public boolean confirm(String message) throws IOException {
                        return promptOperator(message);
                    }

                    @Override
                    public void notify(String message) {
                        notifyOperator(message);
                    }
                },
                new RmiRemoteRecords(selfRef.getNodeId(), localRecordStateMap, rmiManager::connectBySaeId),
                pairLocks::acquire,
                kemFill,
                rmiManager.getKnownSaeNodes()
        );
    }

    private static void logSocketFailure(Exception ex) {
        LOG.log(Level.WARNING, "Socket input handling failed: " + explainFailure(ex), ex);
    }

    public static String provisionFailure(Throwable ex, boolean handshakeDone) {
        if (SeUsbLink.DEVICE_NOT_INITIALIZED.equals(ex.getMessage())) {
            return ex.getMessage();
        }
        if (!handshakeDone) {
            return "The device did not complete the TLS handshake. " + SeProvisionAck.REFRESH_TRIES;
        }
        return operatorFailure(ex);
    }

    private static String operatorFailure(Throwable ex) {
        PairLockLostException lockLost = findCause(ex, PairLockLostException.class);
        if (lockLost != null) {
            return PairLockLostException.ABORT_MESSAGE;
        }
        if (findCause(ex, SocketTimeoutException.class) != null) {
            return "Device did not respond in time. Session ended; reconnect the device to start again.";
        }
        Qkd014ClientException qkd = findCause(ex, Qkd014ClientException.class);
        if (qkd != null) {
            String detail = qkd.getMessage();
            if (detail != null && !detail.isBlank()) {
                return "QKD failure: " + detail;
            }
            return "QKD failure";
        }
        if (ex instanceof NotBoundException || findCause(ex, NotBoundException.class) != null) {
            return "SAE unreachable";
        }
        if (ex instanceof RemoteException) {
            return "SAE unreachable";
        }
        for (Throwable current = ex; current != null; current = current.getCause()) {
            String device = current.getMessage();
            if (device != null && device.endsWith(SeProvisionAck.REFRESH_TRIES)) {
                return device;
            }
        }
        IOException io = findCause(ex, IOException.class);
        if (io != null && io.getMessage() != null && !io.getMessage().isBlank()) {
            return io.getMessage();
        }
        return "transmission failed";
    }

    private static String explainFailure(Throwable ex) {
        if (ex instanceof Qkd014ClientException) {
            return ex.getMessage();
        }
        if (ex instanceof NotBoundException) {
            return "Target SAE RMI object not found — is the peer node running and registered? ("
                    + ex.getMessage() + ")";
        }
        if (ex instanceof RemoteException) {
            Throwable cause = ex.getCause();
            while (cause != null) {
                if (cause instanceof Qkd014ClientException) {
                    return "Target SAE failed while resolving QKD keys: " + cause.getMessage();
                }
                cause = cause.getCause();
            }
            return "Target SAE RMI call failed: " + ex.getMessage();
        }
        String message = ex.getMessage();
        return message == null || message.isBlank() ? ex.getClass().getSimpleName() : message;
    }

    private static <T extends Throwable> T findCause(Throwable ex, Class<T> type) {
        for (Throwable current = ex; current != null; current = current.getCause()) {
            if (type.isInstance(current)) {
                return type.cast(current);
            }
        }
        return null;
    }

    private boolean promptOperator(String message) throws IOException {
        try {
            return operatorConsole.confirmDeletion(message);
        } catch (Exception e) {
            throw new IOException("Operator confirmation failed", e);
        }
    }

    /**
     * Stops RMI and the USB provision loop, and terminates worker threads.
     **/
    @Override
    public synchronized void close() {
        if (!running) {
            recordRetention.close();
            pairLocks.close();
            executor.shutdownNow();
            return;
        }

        running = false;
        rmiManager.stop();
        recordRetention.close();
        pairLocks.close();
        executor.shutdownNow();
        closeHsmResources();
    }

    private void closeHsmResources() {
        if (pqmi != null) {
            pqmi.close();
            pqmi = null;
        }
        tlsContext = null;
        deviceTlsContext = null;
    }

    /** The own entry's {@code spkiSha384} must match the leaf this node presents; a swapped cert or directory stops the start. */
    private void requireOwnPin() throws Exception {
        Path ownLeaf = TlsStores.nodeLeafPem(tlsNodeId);
        SaeNodes.requireOwnPin(rmiManager.selfEntry(), TlsStores.readPemCerts(ownLeaf).get(0), ownLeaf.toString());
    }

    private boolean usbConfigured() {
        return currentUsbTarget() != null;
    }

    private UsbTarget currentUsbTarget() {
        int baudRate = Integer.parseInt(envOrDefault(
                "USB_BAUD_RATE", Integer.toString(SeUsbLink.DEFAULT_BAUD)));
        String serial = envOrDefault("USB_SERIAL_PORT", SeUsbLink.DEFAULT_PORT);
        if (usbDisabled(serial)) {
            return null;
        }
        return new UsbTarget(serial, baudRate);
    }

    private static boolean usbDisabled(String serialPort) {
        String v = serialPort.trim();
        return v.isEmpty()
                || v.equalsIgnoreCase("none")
                || v.equalsIgnoreCase("off")
                || v.equalsIgnoreCase("disabled")
                || v.equals("-");
    }

    private record UsbTarget(String serialPort, int baudRate) {
    }

    /**
     * Entry point.
     *
     * <p>All configuration is read from environment variables (see {@code .env} / {@code env/node-N.env}).
     *
     * <p>Required environment variables:
     * <ul>
     *   <li>{@code SAE_ID}            – local SAE identifier; selects the own entry of {@code SAE_NODES_FILE}</li>
     *   <li>{@code SAE_NODES_FILE}    – SAE directory, identical at every site: per SAE its {@code name}
     *       (HSM key + leaf {@code certs/{name}.pem}), {@code location}, advertised {@code hostname},
     *       RMI registry {@code port} and leaf {@code spkiSha384} pin
     *       ({@code [{"saeId":"sae-2","name":"Bob","location":"Berlin","hostname":"127.0.0.1","port":2020,"spkiSha384":"<hex>","kmeSaeId":"sae-2"}]}).
     *       Must be a regular file that is not group- or other-writable; the own pin must match the own leaf.</li>
     *   <li>{@code QKD_BASE_URL}              – KME API base URL for {@link Qkd014Client}</li>
     *   <li>{@code QKD_HSM_KEY_ALIAS}         – CryptoServer keystore alias (CertGenerator QuKayDee import)</li>
     *   <li>{@code QKD_TRUSTSTORE_PATH}       – QuKayDee KME server CA (PKCS#12 or PEM; public only)</li>
     *   <li>{@code DB_URL}                    – SQLite JDBC URL for this node (e.g. {@code jdbc:sqlite:data/qkd-sae-1.db})</li>
     * </ul>
     *
     * <p>HSM connection ({@code HSM_DEVICE}, {@code HSM_USER}, {@code HSM_PIN}, …) comes from
     * {@code env/hsm.env} — source it together with the node's own env file before running
     * {@code mvn exec:java} (see {@code modules/sae-node/README.md}).
     *
     * <p>Optional environment variables:
     * <ul>
     *   <li>{@code NODE_RMI_BIND}            – local RMI registry and object-port bind address
     *       (default: the own entry's {@code hostname})</li>
     *   <li>{@code USB_SERIAL_PORT}          – CDC path, or {@code auto} / {@code scan}; {@code none} skips USB</li>
     *   <li>{@code USB_BAUD_RATE}            – serial baud (default: {@code 115200})</li>
     *   <li>{@code RECORD_RETENTION_DAYS}    – delete DB rows older than this many days (default: {@code 14})</li>
     *   <li>{@code QKD_TRUSTSTORE_PASSWORD}  – truststore password if PKCS#12
     *       (falls back to {@code QKD_KEYSTORE_PASSWORD}; stdin prompt if neither is set)</li>
     *   <li>{@code PQC_CERTS_DIR}             – cert directory (default: {@code certs})</li>
     *   <li>{@code APP_LOG}                  – {@code FULL} prints every log; {@code TERMINAL}
     *       (default, also when unset) prints operator text and one stderr line per
     *       SEVERE record. INFO and WARNING stay in SQLite only.</li>
     * </ul>
     *
     * <p>Node identity certs are HSM-backed: {@code $PQC_CERTS_DIR/<name>.pem} (leaf)
     * and {@code $PQC_CERTS_DIR/ca/root-ca.pem} (RMI trust). Device {@code PROVISION} TLS
     * presents the same node identity but trusts {@code $PQC_CERTS_DIR/ca/client_ca.pem}.
     * Provision with {@code CertGenerator}.
     */
    public static void main(String[] args) throws InterruptedException {
        AppLogging.bindTerminal();
        try {
            SqliteLogging.install(DatabaseConfig.getDbUrl());
        } catch (RuntimeException ex) {
            LOG.log(Level.SEVERE, "Invalid database configuration: " + ex.getMessage(), ex);
            System.exit(1);
            return;
        }
        String saeId;
        String qkdBaseUrl;
        try {
            saeId = requireEnv("SAE_ID");
            qkdBaseUrl = requireEnv("QKD_BASE_URL");
        } catch (IllegalStateException ex) {
            LOG.log(Level.SEVERE, "Invalid node environment: " + ex.getMessage(), ex);
            System.exit(1);
            return;
        }

        SaeNodes directory;
        SaeNodes.Entry self;
        try {
            directory = SaeNodes.fromEnvironment();
            self = directory.self(saeId);
        } catch (RuntimeException ex) {
            LOG.log(Level.SEVERE, "Invalid SAE directory: " + ex.getMessage(), ex);
            System.exit(1);
            return;
        }
        String tlsNodeId = self.name();

        HikariDataSource dataSource = DB.createDataSource();
        try (var connection = dataSource.getConnection()) {
            LOG.info("Connected to SQLite: " + DatabaseConfig.getDbUrl());
        } catch (SQLException e) {
            LOG.log(Level.SEVERE, "Database connection failed: " + e.getMessage(), e);
            dataSource.close();
            System.exit(1);
        }

        try {
            Pqmi pqmi = Pqmi.fromEnvironment();
            Qkd014Client qkdClient = loadQkdClient(qkdBaseUrl, pqmi);

            Address address = self.address();
            NodeRef selfRef = new NodeRef(address, self.spkiSha384()); // the pin is the identity between sites

            Node node = new NodeBootstrap(dataSource).create(selfRef, tlsNodeId, directory, qkdClient);
            node.usePqmi(pqmi);
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                node.close();
                dataSource.close();
            }, "node-shutdown"));

            node.start();
            LOG.info("Node " + saeId + " started — RMI " + address);

            Thread.currentThread().join();
        } catch (Exception ex) {
            LOG.log(Level.SEVERE, "Failed to start node: " + ex.getMessage(), ex);
            dataSource.close();
            System.exit(1);
        }
    }

    private static Qkd014Client loadQkdClient(String qkdBaseUrl, Pqmi pqmi) throws Exception {
        String hsmAlias = requireEnv("QKD_HSM_KEY_ALIAS");
        String truststorePath = requireEnv("QKD_TRUSTSTORE_PATH");
        char[] password = EnvSecrets.envOrScan(
                "QKD_TRUSTSTORE_PASSWORD", "QKD_KEYSTORE_PASSWORD").toCharArray();
        return Qkd014Client.fromHsm(
                pqmi,
                qkdBaseUrl,
                hsmAlias,
                Path.of(truststorePath),
                password,
                SoftwareTls.TlsProfile.CLASSICAL
        );
    }

    private static String env(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }

    private static String envOrDefault(String name, String defaultValue) {
        String value = env(name);
        return value == null ? defaultValue : value;
    }

    private static String requireEnv(String name) {
        String value = env(name);
        if (value == null) {
            throw new IllegalStateException("Required environment variable is not set: " + name);
        }
        return value;
    }

    private static ThreadFactory newDaemonFactory(String prefix) {
        return runnable -> {
            Thread thread = new Thread(runnable);
            thread.setName(prefix + "-" + thread.threadId());
            thread.setDaemon(true);
            return thread;
        };
    }
}
