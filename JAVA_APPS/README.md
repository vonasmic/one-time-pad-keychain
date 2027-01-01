# JAVA_APPS

The SAE root CA, client CA, SAE/device leaves and owner identity use ML-DSA-65. PURE_PQC offers mldsa65 only; CLASSICAL retains external KME compatibility. PQMI selects ML_DSA_KT_65 (3), which requires verification on the deployed HSM. Software tests use disposable certificates and do not replace operator credentials.

Java applications using **Bouncy Castle JSSE** for the TLS protocol engine, **Utimaco SecurityServer JCE** for classical crypto (SAE / CertGenerator), and **PQMI** for HSM ML-DSA identity signing. **UserApp does not use the HSM.**

The device connects to **two** of these processes over USB CDC: **USER** (UserApp) and **SAE** (SaeNode). UserApp is not an SAE. CDC is framed (`fel.cvut.usb.UsbFrame` in `usb-cdc`): type `0x00` is a console command, type `0x01` is a Secure payload (TLS or the OWNER SET blob). Each app terminates TLS on that stream.

Application sources live under `modules/<module>/src/` (standard Maven layout). Maven modules: `se-wire`, `tls-software`, `tls-hsm`, `usb-cdc`, `cert-generator`, `user-app`, `lab-switch`, `sae-node`, `se-bench`, `hw-flow`, `coverage-report` (JaCoCo aggregate). Run every `mvn -pl :<module> -am exec:java` from `JAVA_APPS` so `certs/` and `env/` resolve. UserApp depends on `se-wire`, `usb-cdc`, and `tls-software` (no HSM / RMI / DB).

| Application | Entry point | README |
| --- | --- | --- |
| [CertGenerator](modules/cert-generator/README.md) | `fel.cvut.certGen.CertGenerator` | Lab-only PKI / HSM provision |
| [SaeNode](modules/sae-node/README.md) | `fel.cvut.node.Node` | **SAE**: QKD, DB, RMI, USB `PROVISION`, operator stdin |
| [UserApp](modules/user-app/README.md) | `fel.cvut.userapp.UserApplication` | **USER**: USB OTP encrypt / decrypt / manage (not SAE). After pairing, `PAIRING EXPORT` is required before a reflash |
| [LabSwitch](modules/lab-switch/README.md) | `fel.cvut.lab.LabSwitchApp` | Lab USB owner USER/SAE (`./run-all.sh`; dual panes) |
| [se-bench](modules/se-bench/README.md) | `fel.cvut.userapp.SeBench` | SE timing benchmarks over USB CDC |
| [hw-flow](modules/hw-flow/README.md) | JUnit `@Tag("system")` | Opt-in whole-flow test: host only, or mixed hardware when `HW_FLOW_HW_PORT` is set; skipped by default `mvn test` |

## Contents

- [TLS](#tls)
- [HSM / PQMI](#hsm--pqmi)
- [HSM setup](#hsm-setup)
- [Secrets](#secrets)
- [System tests](#system-tests)

## TLS

- Profiles: `SoftwareTls.TlsProfile.PURE_PQC` (TLS 1.3 + MLKEM768 + mldsa65 + `TLS_AES_256_GCM_SHA384` only, the single suite of the token firmware) and `CLASSICAL` (same PQC preferred, then TLS 1.2 + x25519 / classical signatures; BC JSSE default cipher suites)
- Inter-node RMI uses `PURE_PQC`; its truststore holds only the SAE `root-ca`. Peers are also pinned by leaf SPKI SHA-384 (`spkiSha384` in the SAE directory `SAE_NODES_FILE`, see [SaeNode](modules/sae-node/README.md#sae-directory))
- Device `PROVISION` uses `PURE_PQC` on USB CDC with the same HSM node identity; its separate truststore holds only `client_ca` (**device** certs). UserApp is a separate TLS server over CDC for `ENCRYPT` / `DECRYPT` / `MANAGE`.
- QKD KME mTLS uses `CLASSICAL` with CryptoServer HSM keys (`CertGenerator` imports `certs/qkd/*-client.p12` → `QKD_HSM_KEY_ALIAS`); truststore is public KME CA only
- Node identity (lab): `CertGenerator` (`env/certgen.env`) → listed node PEMs + HSM keys, client CA, and QuKayDee PKCS#12 import
- Diagrams: trust anchors, truststores and pins in [`diagrams/trust_pki.drawio`](../diagrams/trust_pki.drawio); deployment design and install steps in [`diagrams/deployment.drawio`](../diagrams/deployment.drawio)

### Provider routing (`TlsProviders.install`)

`HsmNodeTls.install(session)` (also used by the TLS context factories) logs into CryptoServer,
then `installOrdered(...)` so `Security` order is this list, highest priority first:

| # | Provider                            | Need                                         | How                                                                 |
| - | ----------------------------------- | -------------------------------------------- | ------------------------------------------------------------------- |
| 1 | `BouncyCastleJsseProvider` (`bctls`) | TLS protocol                                  | helper pinned to BC; alternate = `HsmSigningProvider`               |
| 2 | Bouncy Castle (`bcprov`)            | Software JCE: ML-KEM, HKDF, HMAC, verify, PEM/PKCS#12 | `installOrdered` reseats any pre-existing `BC`              |
| — | Utimaco `CryptoServer` JCE          | HSM keystore, record AES-GCM, classical TLS identity sign | one logged-in instance for the JVM lifetime, passed explicitly (not in `Security`) |
| — | `HsmSigningProvider`                | TLS identity sign (CryptoServer or PQMI)      | JSSE **alternate** only (not in `Security`); `HsmGate` + audit log  |

Unscoped JCE lookups never reach the HSM; only code that names the CryptoServer instance does.

JSSE tries BC `initSign` first; an HSM private key fails with `InvalidKeyException`, then the
alternate signs on the HSM. There is no software fallback for TLS identity keys.
`SoftwareTls.TlsProfile` is a data-driven enum (protocols/named-groups/signature-schemes/cipher-suites per
constant), so adding or tuning a cipher profile means editing one enum constant.

## HSM / PQMI

| File | Role |
| --- | --- |
| [`tls/SoftwareTls.java`](modules/tls-software/src/main/java/fel/cvut/tls/SoftwareTls.java) | Software TLS: profiles, PEM/PKCS#12, USB wrapServer |
| [`tls/HsmNodeTls.java`](modules/tls-hsm/src/main/java/fel/cvut/tls/HsmNodeTls.java) | SAE HSM TLS factories |
| [`tls/TlsProviders.java`](modules/tls-hsm/src/main/java/fel/cvut/tls/TlsProviders.java) | JCE/JSSE bootstrap, CryptoServer keystore import/load, PQMI ML-DSA shim |
| [`tls/TlsStores.java`](modules/tls-software/src/main/java/fel/cvut/tls/TlsStores.java) | Trust/leaf PEM & PKCS#12 loading (public material) |
| [`utimaco/Pqmi.java`](modules/tls-hsm/src/main/java/fel/cvut/utimaco/Pqmi.java) | HSM env + ephemeral CXI/PQMI ops (ML-DSA keygen/sign) |
| [`utimaco/HsmGate.java`](modules/tls-hsm/src/main/java/fel/cvut/utimaco/HsmGate.java) | Serializes PQMI CXI and CryptoServer JCE access to one device |
| [`certGen/CertGenerator.java`](modules/cert-generator/src/main/java/fel/cvut/certGen/CertGenerator.java) | Provision: PQC node certs + QuKayDee PKCS#12 → HSM |

`Node` owns a `Pqmi` config handle and `SSLContext`; `TlsProviders.install` keeps one logged-in CryptoServer JCE provider for the JVM. Both paths use `HsmGate` so CXI and JCE never overlap on the HSM.

How to run a node (operator stdin + USB provision):
[`modules/sae-node/README.md`](modules/sae-node/README.md).

How to run the USB OTP encrypt/decrypt console (no HSM):
[`modules/user-app/README.md`](modules/user-app/README.md).

Shared CDC helpers:
[`modules/usb-cdc/README.md`](modules/usb-cdc/README.md).

Node identity is `certs/{Node}.pem` plus the HSM key (`{HSM_MLDSA_GROUP}/{Node}`).

`vendor/pqmi-java/` is copied locally from Utimaco QuantumProtect Java_UTI (not committed; Utimaco license). Maven compiles it as an extra source root.

`vendor/securityserver-jce.jar` is the Utimaco SecurityServer JCE provider (`CryptoServerProvider`). Referenced from `pom.xml` as a system-scoped dependency — place the jar under `vendor/` (not committed; Utimaco license).

`vendor/cryptoservercxi.jar` is the full CryptoServer CXI API (from Utimaco `CryptoServerCXI.jar`), pre-adjusted for JCE compatibility (`CryptoServerCXI.Item` and `TAG_*` are public). Copy from your Utimaco install only if you upgrade SDK versions — then re-apply the same visibility patch or keep this vendor copy.

## HSM setup

Unzip the Utimaco SDKs into the repo (contents are gitignored; see the folder READMEs):

- [`ultimaco/hsm-simulator/`](../ultimaco/hsm-simulator/README.md) — SecurityServer / ADMIN key / `csadm`
- [`ultimaco/quantum-protect/`](../ultimaco/quantum-protect/README.md) — QP simulator + PQC firmware (`.mtc`)

PIN `12345678` must match `env/hsm.env`. From the **repo root**, `./run-all.sh` (or `scripts/hsm.sh`) talks to an already-running simulator and runs one-time `csadm` init when `CXI_HMAC` / PQMI firmware are missing. It does not start the Windows simulator.

Paths below use the git root so they work from any directory.

**Linux (bash)** — `cs_sim.sh` finds its own directory. `csadm` is the binary in `hsm-simulator`, not something on `PATH`.

Terminal 1 — start simulator (leave running):

```bash
ROOT="$(git rev-parse --show-toplevel)"
"$ROOT/ultimaco/quantum-protect/linux/sim5_linux/bin/cs_sim.sh"
```

Terminal 2 — one-time init (Quantum Protect Quick Start 4.4–4.6):

```bash
ROOT="$(git rev-parse --show-toplevel)"
export ADMIN_KEY="$ROOT/ultimaco/hsm-simulator/Software/Linux/Administration/key/ADMIN_SIM.key"
export QP_FW="$ROOT/ultimaco/quantum-protect/linux/firmware/1.5.0.0/sim5_linux"
export CSADM="$ROOT/ultimaco/hsm-simulator/Software/Linux/Administration/csadm"
export DEV=3001@127.0.0.1

"$CSADM" Dev=$DEV LogonSign=ADMIN,$ADMIN_KEY GetState
"$CSADM" Dev=$DEV LogonSign=ADMIN,$ADMIN_KEY ListUsers
"$CSADM" Dev=$DEV LogonSign=ADMIN,$ADMIN_KEY DeleteUser=CXI_HMAC
"$CSADM" Dev=$DEV LogonSign=ADMIN,$ADMIN_KEY AddUser=CXI_HMAC,00000002{CXI_GROUP=*},hmacpwd,87654321
"$CSADM" Dev=$DEV LogonPass=CXI_HMAC,87654321 ChangeUser=CXI_HMAC,12345678
"$CSADM" Dev=$DEV LogonSign=ADMIN,$ADMIN_KEY ListUsers
"$CSADM" Dev=$DEV LogonSign=ADMIN,$ADMIN_KEY MBKListKeys
"$CSADM" Dev=$DEV LogonSign=ADMIN,$ADMIN_KEY LoadFile=$QP_FW/hbs_sim_linux.mtc LoadFile=$QP_FW/ml_sim_linux.mtc LoadFile=$QP_FW/pqmi_sim_linux.mtc Restart
"$CSADM" Dev=$DEV LogonSign=ADMIN,$ADMIN_KEY GetBootLog
"$CSADM" Dev=$DEV LogonSign=ADMIN,$ADMIN_KEY ListFirmware
```

**Windows (PowerShell)** — Terminal 1 must `cd` into `bin` first (`cs_sim.bat` runs `.\bl_sim5.exe` relative to the current directory, not the batch file).

Terminal 1 — start simulator (leave running):

```powershell
$ROOT = (git rev-parse --show-toplevel)
cd $ROOT\ultimaco\quantum-protect\windows\sim5_windows\bin
.\cs_sim.bat
```

Terminal 2 — one-time init (Quantum Protect Quick Start 4.4–4.6):

```powershell
$ROOT = (git rev-parse --show-toplevel)
$env:ADMIN_KEY = "$ROOT\ultimaco\hsm-simulator\Software\Windows\Administration\key\ADMIN_SIM.key"
$env:QP_FW     = "$ROOT\ultimaco\quantum-protect\windows\firmware\1.5.0.0\sim5_windows"
$env:CSADM     = "$ROOT\ultimaco\hsm-simulator\Software\Windows\Administration\csadm.exe"
$env:DEV        = "3001@127.0.0.1"

& $env:CSADM Dev=$env:DEV LogonSign=ADMIN,$env:ADMIN_KEY GetState
& $env:CSADM Dev=$env:DEV LogonSign=ADMIN,$env:ADMIN_KEY ListUsers
& $env:CSADM Dev=$env:DEV LogonSign=ADMIN,$env:ADMIN_KEY DeleteUser=CXI_HMAC
& $env:CSADM Dev=$env:DEV LogonSign=ADMIN,$env:ADMIN_KEY AddUser="CXI_HMAC,00000002{CXI_GROUP=*},hmacpwd,87654321"
& $env:CSADM Dev=$env:DEV LogonPass=CXI_HMAC,87654321 ChangeUser=CXI_HMAC,12345678
& $env:CSADM Dev=$env:DEV LogonSign=ADMIN,$env:ADMIN_KEY ListUsers
& $env:CSADM Dev=$env:DEV LogonSign=ADMIN,$env:ADMIN_KEY MBKListKeys
& $env:CSADM Dev=$env:DEV LogonSign=ADMIN,$env:ADMIN_KEY LoadFile=$env:QP_FW\hbs_sim_win.mtc LoadFile=$env:QP_FW\ml_sim_win.mtc LoadFile=$env:QP_FW\pqmi_sim_win.mtc Restart
& $env:CSADM Dev=$env:DEV LogonSign=ADMIN,$env:ADMIN_KEY GetBootLog
& $env:CSADM Dev=$env:DEV LogonSign=ADMIN,$env:ADMIN_KEY ListFirmware
```

`unable to open Keyfile` means `ADMIN_KEY` does not point at a real file — verify with `Test-Path $env:ADMIN_KEY` (Windows) or `test -f "$ADMIN_KEY"` (Linux).

Skip the `LoadFile` line if the QP simulator already has PQ modules. Physical cHSM: `ADMIN_CAAK.key`, `DEV=4001@<host>`, firmware under `.../uta/`.

### Provision (CertGenerator)

Full description, run commands, and every env variable:
[`modules/cert-generator/README.md`](modules/cert-generator/README.md).

With the simulator running:

```bash
cp env/example/hsm.env.example env/hsm.env
cp env/example/certgen.env.example env/certgen.env
set -a && source env/hsm.env && set +a
mvn -pl :cert-generator -am exec:java
```

From the repo root the same run is `scripts/java.sh certgen`.

CertGenerator and its software CAs are for lab use only.

No menu. Missing CAs, node HSM keys / PEMs, client bundles, and QuKayDee PKCS#12 aliases
are created or imported; existing material is left alone.

SAE root CA lives in `certs/ca/root-ca.p12` (software). Client CA lives in `certs/ca/client_ca.p12` (software) for signing on-chip device CSRs. The owner identity in `certs/user/` is self-signed. The device does **not** embed a client CA: ENCRYPT/DECRYPT pin the TLS peer to the enrolled owner key (UserApp cert). Enroll over USB `OWNER SET` (unsigned blob: reset password + owner SPKI + optional SAE CA). Device ML-DSA is generated on-chip; `CLIENT CSR` + MANAGE `INSERT SIGNED CSR` (cert only) install the leaf.

### Node startup

`env/hsm.env` (copy from `env/example/hsm.env.example`) holds the Utimaco connection
(`HSM_DEVICE`, `HSM_USER`, `HSM_PIN`, `HSM_MLDSA_GROUP`) shared by every node process. Each
node's own env file (`env/node-N.env`, from `env/example/.env.example`) holds its site-local
settings: `SAE_ID` and `SAE_NODES_FILE`, the SAE directory (`env/sae-nodes.json`) that every
site holds an identical copy of. The node's entry there gives its name (HSM key and leaf cert
`certs/{name}.pem`), advertised hostname and RMI port; `scripts/rmi-pins.py` fills the
`spkiSha384` pins from `scripts/java.sh certgen` / `node`. From the repo root:

```bash
scripts/java.sh node env/node-1.env
```

Or source both env files and run Maven from `JAVA_APPS` — Java only sees process environment
variables:

```bash
set -a
source env/hsm.env
source env/node-1.env
set +a
mvn -pl :sae-node -am exec:java
```

After an HSM reinit, run `CertGenerator` before starting nodes — the node process does
not create HSM keys automatically.

Database setup and every node env variable: [`modules/sae-node/README.md`](modules/sae-node/README.md).

## Secrets

Passwords and PINs are loaded with `EnvSecrets.envOrScan` (`fel.cvut.se`): the first non-blank
environment variable among the given names; for CertGenerator, then the same key in
`env/certgen.env`; otherwise a masked prompt (`Console.readPassword`) on an interactive terminal.
Without an interactive terminal the call fails with `IllegalStateException`; stdin is never read,
so a secret cannot be piped in. **In production, do not put these secrets in env files or process
environment** — leave them unset and enter them at the masked prompt so they are not visible in
shell history, process listings, or committed config.

| Secret | Used by |
| --- | --- |
| `HSM_PIN` | SaeNode, CertGenerator (via `Pqmi`) |
| `PKCS12_PASSWORD` | CertGenerator (CA / QuKayDee PKCS#12) |
| `QKD_TRUSTSTORE_PASSWORD` (or `QKD_KEYSTORE_PASSWORD`) | SaeNode, Qkd014Demo |
| `USERAPP_OWNER_P12_PASSWORD` | UserApp, se-bench |
| `USERAPP_CLIENT_CA_P12_PASSWORD` | UserApp (read at startup; used by INIT LAB), se-bench (`initlab`) |
| `SEBENCH_PIN`, `SEBENCH_OWNER_PASSWORD`, `SEBENCH_SAE_P12_PASSWORD`, `SEBENCH_SAE_CA_P12_PASSWORD` | se-bench |
| `HW_FLOW`, `HW_FLOW_PIN`, `HW_FLOW_HW_PORT` | hw-flow system tests ([README](modules/hw-flow/README.md)) |

Lab templates under `env/example/` may show example values for local simulator work only.

## System tests

Default `mvn test` skips [`modules/hw-flow`](modules/hw-flow/README.md). That test starts two real SAE processes and two tokens, and proves enroll → peer → provision → encrypt/decrypt. Unset `HW_FLOW_HW_PORT` runs two `se_host` tokens. Set it to use the board for token B; a missing board fails the run. It needs the HSM simulator, QuKayDee, and `se_host`. Stop `./run-all.sh` first.

```bash
# repo root; HSM already up; host only
HW_FLOW_PIN='your-8-to-16-char-pin' scripts/hw-flow.sh

# mixed hardware: token A is se_host, token B is the board
HW_FLOW_PIN='your-8-to-16-char-pin' HW_FLOW_HW_PORT=auto scripts/hw-flow.sh
```

