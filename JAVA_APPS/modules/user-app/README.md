# UserApp

**USER** application: USB console for the home-PC user. This is **not** an SAE.
The device connects to this process for OTP **encrypt / decrypt** and **MANAGE**
(INIT / OWNER / PEER / CREDS). Provision is a separate **SAE** path: the SAE
node ([SaeNode](../sae-node/README.md)). This process does
**not** use the HSM: the owner ML-DSA key is loaded from `certs/user/user.p12` (or
PEM fallback) into Bouncy Castle JSSE. The user key is never embedded in firmware.

Entry point: `fel.cvut.userapp.UserApplication`.

ENCRYPT / DECRYPT on the device: [`diagrams/encrypt_decrypt_flow.drawio`](../../../diagrams/encrypt_decrypt_flow.drawio).

Working directory must be `JAVA_APPS` (so `certs/` resolves).

## Prompt

The menu is a short block reprinted under the previous result. `HELP` (or `?`)
prints command interface **v2** with one line per command. `quit` / `q` / `exit`
leaves. Recognized **APP** commands run Java wrappers; any other line is sent
as a type `0x00` command frame (`SeUsbLink.transact`).

```text
OK encrypt reply (hex):
01000000fd000800137a904788883450

────────────────────────────────────────────
COMMANDS
INIT        LAB | PROD
STANDALONE  CSR EXPORT | INSERT SIGNED CSR
            PAIRING LOAD | OWNER | REPLACE
USAGE       ENCRYPT | DECRYPT | STATUS
PEERS       PEER ADD | REMOVE | LIST | CARD
TROPIC      PING | INFO | PUB | KEM PUB
            OTP STATUS
CHIP        CLIENT INFO | CLIENT CSR | HELP
QUIT        quit | q | exit
────────────────────────────────────────────
APP>
```

On a terminal, success is green, errors red, warnings yellow, and hex cyan.
Group labels are blue. Color is off when stdout is not a terminal, `TERM=dumb`,
or `NO_COLOR` / `USERAPP_NO_COLOR` is set. `FORCE_COLOR` (anything other than
`0` or `false`) turns it back on. Bold and dim stay when `NO_COLOR` is set.

`APP_LOG=FULL` sends logs and library prints to stderr. The command menu stays
on stdout. `APP_LOG=TERMINAL` (the default, including when unset) prints that menu,
command results, and one stderr line per SEVERE log record (no stack
trace). INFO and WARNING stay off the terminal.

### APP commands

| Command | What it does |
| --- | --- |
| `ENCRYPT` / `E` | Arm TLS encrypt, send PIN + message, print pad reply hex |
| `DECRYPT` / `D` | Arm TLS decrypt, send PIN + encrypt reply |
| `STATUS` / `OTP STATUS` | USB `TROPIC OTP STATUS` — ASCII bytes left / bytes written per half (`enc=A/B B dec=C/D B`) |
| `PEER ADD` | nickname + 96-hex peer hash + Tropic pad length → unsigned MANAGE TLS |
| `PEER CARD` | prompt for the nickname the other side stores; print a four-line paste block (`PEER ADD`, name, hash, pad) |
| `CLIENT INFO` | same nickname; labeled `Name` / `Hash` / `Tropic pad` lines |
| `PEER LIST` / `PEER REMOVE` | LIST is USB (`name hash pad_plain`); REMOVE is unsigned MANAGE TLS |
| `INIT LAB` | Lab enrollment: OWNER SET, MANAGE KEYGEN (empty ECC only), KEM INIT, CLIENT CSR, local client-CA sign, INSERT SIGNED CSR. Never pairs |
| `CSR EXPORT` | Dump only the on-chip ML-DSA public key (`CLIENT CSR`) into `client-csr.hex` next to the device cert. Does not sign or install |
| `INSERT SIGNED CSR` | Install signed device leaf from `USERAPP_DEVICE_CERT` (MANAGE cmd 6, cert DER only) |
| `INIT PROD` | Production enrollment: same identity path **without** local CA sign or cert install; optional MANAGE PAIRING (saves `pairing-key.hex`) |
| `PAIRING LOAD` | After a reflash: restore host pairing key from `pairing-key.hex` (MANAGE cmd 9). Run `OWNER SET` first. Restores L3 only |
| `OWNER` | Enroll this UserApp cert (`OWNER SET` unsigned blob + reset password + SAE CA) |
| `REPLACE` | `OWNER REPLACE` over unsigned MANAGE TLS (reset password, not M&D) |
| `HELP` / `?` | Print command interface v2. Not sent to the chip |

USB command for OTP is `{MODE} {unix}`. After TLS this process is a loopback
TLS server over CDC. PIN for ENCRYPT/DECRYPT is **only inside TLS**.

`PEER ADD` takes a 96-hex SHA-384 of the peer SPKI and the peer's Tropic plaintext pad length (USB `TROPIC PAD LEN` on that device). A four-line paste from `PEER CARD` fills nickname, hash, then pad length. The UserApp certificate **is** the device owner key. `CLIENT HASH` is a chip passthrough for enrollment.

### Chip lines (passthrough)

Any line that is not an APP command is sent as a type `0x00` command frame. The
reply is drained until idle and printed (ASCII / hex). Errors are `failed`.

- `CLIENT HASH` / `CLIENT CSR` / `TROPIC PUB` / `TROPIC OTP STATUS` / `TROPIC PAD LEN` / `PEER LIST` are type `0x00` replies.
- `HELP` / `?` stay in this process (command interface v2). They are not the chip `HELP` listing.
- `PROVISION`, `ENCRYPT`, `DECRYPT`, and `MANAGE` are **refused** on passthrough: they arm type `0x01` TLS. Use `ENCRYPT`, `DECRYPT`, `PEER ADD`, `PEER REMOVE`, `INIT LAB`, or `INIT PROD`. Provision is SaeNode.

### INIT LAB / INIT PROD

The prompt shows **Profile: LAB** or **Profile: PROD**. Bare `INIT` / `INIT SAFE` is refused.
PIN is **8–16 printable ASCII** (typed twice). Then `YES`.

Shared sequence:

1. `OWNER SET` then unsigned password + owner SPKI + SAE CA (skipped if already enrolled). Device SK is generated on-chip.
2. MANAGE `KEYGEN` (LAB leaves an occupied ECC slot alone, occupancy from `TROPIC PUB`; PROD replaces it)
3. `MANAGE` KEM INIT with unsigned PIN
4. `CLIENT CSR` → write `client-csr.hex` next to the device cert

**LAB** then signs that CSR with `certs/ca/client_ca.p12` and installs the cert (`MANAGE INSERT SIGNED CSR`, cert only). Pairing is not run; factory SH0 stays.

**PROD** does **not** use the lab client CA and does **not** install a cert. It prints a production warning and writes `client-csr.hex`. After an external CA signs it into `USERAPP_DEVICE_CERT`, run **INSERT SIGNED CSR**. Pairing slot **1–3** or **n**: MANAGE burns SH0; UserApp writes `pairing-key.hex` next to the device cert and does not print the private key. After an MCU erase, **OWNER SET** then **PAIRING LOAD** restores L3 only; pads and the enrolled identity stay lost.

## Lab USB

On silicon / a home PC this process opens `USB_SERIAL_PORT` and holds it.

In `./run-all.sh`, **userapp-1** and **userapp-2** panes run
`scripts/java.sh lab-userapp 1|2`. Each is pinned to one keychain PTY and device
cert. The wrapper starts those processes only while [LabSwitch](../lab-switch/README.md)
owner is `USER` (both at once). Owner `SAE` stops both userapps and restarts
SaeNode with the serial port. This class does not read the lab file.

After a successful arm command the next CDC bytes are TLS (ClientHello). A refused
arm is ASCII `failed`; start the TLS stack immediately after the arm line — no host
leftover demux.

## Prerequisites

- Java 21 and Maven (run from `JAVA_APPS`)
- Client CA from [CertGenerator](../cert-generator/README.md) (`CERTGEN_CLIENT_CA` → `certs/ca/client_ca.p12` + `.pem`)
- Owner identity from the same CertGenerator run (`certs/user/user.p12`, plus `user-cert.pem` and `user-key.pem`). `USERAPP_OWNER_P12_PASSWORD` is that file's `PKCS12_PASSWORD`. A lone `user.p12` with no PEM pair is left as you placed it.
  - trust: `certs/ca/client_ca.pem` (`SoftwareTls.clientCaPem()`)
  - lab device sign: `certs/ca/client_ca.p12`
- USB CDC ACM device (default `auto`: scan for USB `0483:5710`, or the only `/dev/ttyACM*`); an explicit `USB_SERIAL_PORT` is opened as given
- No HSM and no `env/hsm.env`

## How to run

```bash
cd JAVA_APPS
# optional: cp env/example/userapp.env.example env/userapp-1.env && set -a && source env/userapp-1.env && set +a

mvn -pl :user-app -am exec:java
```

Or `scripts/java.sh userapp env/userapp-2.env`. Certificate directory defaults to
`certs/`. Override with `PQC_CERTS_DIR` or `-Dpqc.certs.dir=...`.

## Config

Template: [`env/example/userapp.env.example`](../../env/example/userapp.env.example)
(copy to `env/userapp-1.env` / `env/userapp-2.env`).

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `USB_SERIAL_PORT` | no | `auto` | CDC path, or `auto` / `scan` to find the keychain (`0483:5710`) |
| `USB_BAUD_RATE` | no | `115200` | Serial baud rate |
| `PQC_CERTS_DIR` | no | `certs` | Root of the cert tree |
| `USERAPP_OWNER_CERT` | no | `user/user-cert.pem` | Owner ML-DSA leaf if PKCS#12 is absent |
| `USERAPP_OWNER_KEY` | no | `user/user-key.pem` | Owner private key if PKCS#12 is absent |
| `USERAPP_OWNER_P12` | no | `user/user.p12` | Owner PKCS#12 (preferred TLS identity) |
| `USERAPP_OWNER_P12_PASSWORD` | no* | (prompt) | Owner PKCS#12 password (*masked terminal prompt at startup if unset; **do not set in production env**) |
| `USERAPP_DEVICE_CERT` | no | `client/client-cert.pem` | Signed device leaf installed by INIT LAB or INSERT SIGNED CSR |
| `USERAPP_CLIENT_CA_P12` | no | `ca/client_ca.p12` | Lab client CA used by INIT LAB to sign `CLIENT CSR` |
| `USERAPP_CLIENT_CA_P12_PASSWORD` | no* | (prompt) | Client CA PKCS#12 password (*masked terminal prompt at startup if unset; **do not set in production env**) |
| `USERAPP_SAE_CA` | no | `ca/root-ca.pem` | SAE root CA written into the chip on OWNER / INIT |
| `APP_LOG` | no | `TERMINAL` | `FULL` sends logs to stderr. `TERMINAL` (also when unset) prints the command console plus SEVERE lines on stderr. INFO and WARNING stay off the terminal |

No HSM variables. This process never calls `Pqmi`. Secrets use `EnvSecrets.envOrScan` — see
[JAVA_APPS README — Secrets](../../README.md#secrets).

## Source layout

```text
modules/user-app/
  README.md
  src/main/java/fel/cvut/userapp/        UserApplication, ChipService, OwnerAuth, …
  src/test/java/fel/cvut/userapp/        ChipInit*, ConsoleStyle, OwnerAuth*, PeerCertHash, PeerCommands* tests
```

USB framing (`UsbFrame`, `SeUsbLink.transact` / `readConsole`) lives in
`usb-cdc` ([README](../usb-cdc/README.md), `fel.cvut.usb`).
Type `0x00` is the console; type `0x01` is TLS or the OWNER SET blob.
OTP framing (`SecureOtp`, `SeBytes`) lives in [se-wire](../se-wire/src/main/java/fel/cvut/se/).
Software TLS (`SoftwareTls.createContextFromPem` / `SoftwareTls.createContextFromPkcs12`) lives in
[tls-software](../tls-software/src/main/java/fel/cvut/tls/).
Chip verbs: [COMMANDS.md](../../../stm32u535-trustzone-usb/docs/COMMANDS.md).

### ML-DSA-65 identity preflight

The owner private key, its certificate signature and the complete CA chain use
ML-DSA-65. Software TLS checks this before starting enrollment and reports an
incompatible identity instead of a late `no selectable cipher suite` alert.
Changing the TLS cipher suite does not repair an ML-DSA-44 identity. A new
ML-DSA-65 key is required; re-signing an old public key is insufficient.

A clean lab setup needs fresh root/client CAs, an owner identity, SAE HSM keys
and freshly enrolled device identities. `CertGenerator` creates the root CA, the
client CA, the SAE leaves, and the owner key under `certs/user/`. INIT LAB writes
the device leaf. Existing HSM keys are outside `certs/`:
select a fresh `HSM_MLDSA_GROUP` consistently for CertGenerator and every SAE,
rather than assuming a directory rename replaces HSM keys. Keep the old group
and files until the new setup is verified. `HSM_MLDSA_SPEC` is a key attribute,
not the ML-DSA parameter-set selector; the code selects `ML_DSA_KT_65`.

CertGenerator's owner leaf is signed by the client CA. The device still
authenticates the enrolled public key, not the issuer, so a brought-in
`user.p12` with no PEM pair is also accepted and is not overwritten. From
`JAVA_APPS`, with a fresh `certs/user/` directory and no existing `user.p12`:

```bash
mkdir -p certs/user
keytool -genkeypair -alias user -keyalg ML-DSA-65 -sigalg ML-DSA-65 \
  -dname CN=otp-user -validity 365 -storetype PKCS12 \
  -keystore certs/user/user.p12 -providername BC \
  -providerclass org.bouncycastle.jce.provider.BouncyCastleProvider \
  -providerpath "$HOME/.m2/repository/org/bouncycastle/bcprov-jdk18on/1.84/bcprov-jdk18on-1.84.jar"
```

Keytool prompts for the new password; supply that password to the application
through its normal masked prompt. The preferred owner file is `user/user.p12`.
An organisation-managed owner can instead use a certificate issued by its
ML-DSA-65 CA. Confirm `PQC_CERTS_DIR`, `USERAPP_OWNER_P12` (or the PEM fallback),
`USERAPP_SAE_CA`, `USERAPP_CLIENT_CA_P12` and the device certificate paths point
to the new material. The classical external KME files in `certs/qkd/` are not
ML-DSA signing identities for the controlled links and remain reusable.

Rebuild Java, provision the fresh PKI, install the ML-DSA-65 firmware on each
board using the documented erase-all manufacturing procedure, then run INIT
LAB. Old NV/device certificates and pins do not survive this clean enrollment.
A 1952-byte `CLIENT CSR` identifies a 65 device key; a 1312-byte public key is
not the 65 firmware identity. Do not read the USB device concurrently with a
running benchmark or kiosk. No automatic key replacement or legacy fallback
runs as part of TLS context creation.
