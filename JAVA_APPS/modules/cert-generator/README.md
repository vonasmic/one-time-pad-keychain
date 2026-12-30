# CertGenerator

Both CA and leaf parameter roles select ML-DSA-65. The software issuer accepts a 1952-byte device public key and requires an ML-DSA-65 client CA key and signature. The device stores its private identity as a 32-byte seed in Secure NV; expanded keys exist only in RAM.

Non-interactive PKI / HSM provisioner for SAE nodes, for **lab use only** (as are the software
root and client CAs it creates). There is no menu: one run creates anything still missing and
leaves existing keys alone. Exceptions: it re-issues an owner certificate that is not self-signed
(as a self-signed certificate for the same key) and a node certificate that is not signed by the
current root CA, and it rewrites the owner PKCS#12 and the public CA certificate PEMs.
Private key and PKCS#12 files are created with owner-only permissions on POSIX file systems.

Working directory must be `JAVA_APPS` (so `certs/` and `env/` resolve).

## Prerequisites

- Java 21 and Maven (run from `JAVA_APPS`)
- Utimaco vendor tree: `vendor/pqmi-java/`, `vendor/securityserver-jce.jar`, `vendor/cryptoservercxi.jar`
- `env/hsm.env` sourced for a full run (node keys + QuKayDee import)
- HSM simulator or cHSM up — one-time init is in the
  [JAVA_APPS README — HSM setup](../../README.md#hsm-setup)
- Software CAs do **not** need a live HSM

## What it does

Each run, in order:

1. **Root CA** (`CERTGEN_ROOT_CA`) — load `certs/ca/{name}.p12` if present, otherwise generate
   a new software ML-DSA CA. Always writes `certs/ca/{name}.pem`.
2. **Client CA** (`CERTGEN_CLIENT_CA`) — same, also under `certs/ca/`.
3. **Owner identity** — one software ML-DSA-65 key, `CN=otp-user`, self-signed (not signed by the client CA):
   - missing PEM pair → write `certs/user/user-cert.pem`, `user-key.pem`, and `user.p12`
     (alias `user`, password `PKCS12_PASSWORD`, chain holds only the owner certificate);
   - both PEMs present and self-signed → keep the key and refresh `user.p12`;
   - both PEMs present but not self-signed → re-issue the cert from the same key pair;
   - an ML-DSA-44 pair is refused (the files stay);
   - one PEM without the other is an error;
   - a lone `user.p12` with no PEM pair is left as-is.
4. **Node identities** (`CERTGEN_NODES`) — for each name:
   - if the PQMI ML-DSA key is missing, generate it **inside the HSM** (non-exportable);
   - if the leaf PEM is missing (or a new key was just created), export the public key and
     issue `certs/{Name}.pem` signed by the root CA.
   - if both the HSM key and PEM already exist, skip — unless the PEM is not signed by the
     current root CA, which re-issues it from the HSM public key.
5. **QuKayDee SAE keys** — import every `certs/qkd/*-client.p12` whose CryptoServer alias
   is not already present. Those keys are **not** generated in the HSM. If the directory or
   files are absent, this step is skipped. PKCS#12 files are left on disk.

The node process never creates HSM keys. After an HSM reinit, run CertGenerator again.

If the HSM is down (`NO_CONNECTION` / refused / missing `HSM_*` env), the run still
creates **software** CAs (root + client) and the owner bundle, and skips node keys and QuKayDee import.

Device leaves (`certs/client/`, `certs/client2/`) are written by [UserApp](../user-app/README.md)
**INIT LAB** from the on-chip key (INIT PROD only dumps the CSR). INIT LAB uses
`certs/ca/{CERTGEN_CLIENT_CA}.p12` to sign that CSR; trust at runtime is
`certs/ca/{CERTGEN_CLIENT_CA}.pem`. Both UserApps share `certs/user/`.
`USERAPP_OWNER_P12_PASSWORD` must match `PKCS12_PASSWORD` for the generated `user.p12`.

## Source layout

```text
modules/cert-generator/
  README.md
  src/main/java/fel/cvut/certGen/   CertGenerator, CertGenConfig, HsmKeyImporter
  src/test/java/fel/cvut/certGen/   CertGenConfig, CertGenerator, HSM-unreachable fallback tests
```

TLS / HSM helpers used here live in [tls-hsm](../tls-hsm/src/main/java/fel/cvut/) and [tls-software](../tls-software/src/main/java/fel/cvut/tls/).

## How to run

```bash
cd JAVA_APPS
cp env/example/hsm.env.example env/hsm.env          # once; do not commit the PIN
cp env/example/certgen.env.example env/certgen.env  # once; edit names as needed

set -a && source env/hsm.env && set +a
mvn -pl :cert-generator -am exec:java
```

`env/certgen.env` is read from disk by the process. `env/hsm.env` must be **sourced**
(Java cannot see that file unless the variables are in the environment).

Optional: `CERTGEN_ENV=/path/to/file` selects a different certgen env file.

Already-exported variables override values from the certgen file.

UserApp **INIT LAB** signs the device CSR with `SoftwareLeaf.signRawMlDsa65Leaf` (tls-software, no HSM) and installs it. **INIT PROD** dumps `client-csr.hex` only; after an external CA signs into the device PEM, UserApp **INSERT SIGNED CSR** installs the cert. CertGenerator's own run does **not** read `client-csr.hex`.

QuKayDee PKCS#12 build steps (openssl / keytool) are in [`certs/qkd/README.md`](../../certs/qkd/README.md).
CertGenerator only imports files that are already there.

## Config — `env/certgen.env`

Template: [`env/example/certgen.env.example`](../../env/example/certgen.env.example).

Names are basenames (no path, `.pem` / `.p12` suffix is stripped if present).
CAs live in `certs/ca/`, so `certs/*.pem` is only node leaves. Root CA and client CA names must differ.

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `CERTGEN_ROOT_CA` | no | `root-ca` | SAE trust-anchor basename → `certs/ca/{name}.p12` + `.pem`. |
| `CERTGEN_CLIENT_CA` | no | `client_ca` | Client-auth CA basename → `certs/ca/{name}.p12` + `.pem`. |
| `CERTGEN_NODES` | **yes** | — | Node leaf CNs / HSM key names / `certs/{Name}.pem`. Example: `Alice,Bob,Carol`. |
| `CERTGEN_ENV` | no | `env/certgen.env` | Path to the certgen env file (process environment only, not inside the file). |
| `PKCS12_PASSWORD` | no* | (prompt) | Password for CA / QuKayDee PKCS#12 create/load/import (*read from the environment, then `env/certgen.env`, else a masked terminal prompt; **do not set in production env**) |

`Alice` / `ALICE` / `alice` are stored as `Alice` (same for Bob / Carol) so they match
the `name` field of the SAE directory (`env/sae-nodes.json`) at runtime.

### QuKayDee (no extra certgen variables)

- Looks in `certs/qkd/` for `*-client.p12` (alias = filename without `-client.p12`, e.g. `sae-1-client.p12` → HSM alias `sae-1`).
- PKCS#12 password is `PKCS12_PASSWORD` (same value used when openssl created the files).
- Skips aliases already in the CryptoServer keystore.
- Runtime uses `QKD_HSM_KEY_ALIAS` in the node env file; that is not a CertGenerator input.

## Config — HSM (`env/hsm.env`, must be sourced)

Template: [`env/example/hsm.env.example`](../../env/example/hsm.env.example).
`HSM_PIN` is read with a masked terminal prompt when unset (`EnvSecrets.envOrScan`; stdin is never read).
**In production, leave `HSM_PIN` and `PKCS12_PASSWORD` out of env files** — see
[JAVA_APPS README — Secrets](../../README.md#secrets).

| Variable | Example | Meaning |
| --- | --- | --- |
| `HSM_DEVICE` | `3001@127.0.0.1` | Simulator / cHSM address |
| `HSM_TIMEOUT_MS` | `60000` | CXI timeout |
| `HSM_USER` | `CXI_HMAC` | HSM user |
| `HSM_PIN` | *(local only)* | User PIN (masked terminal prompt if unset; **do not set in production env**) |
| `HSM_MLDSA_GROUP` | `JAVA_APPS` | PQMI key group; node keys live at `{group}/{Node}` |
| `HSM_MLDSA_SPEC` | `0` | PQMI key spec |

## What is not generated here

| Material | Where it lives | Notes |
| --- | --- | --- |
| Node ML-DSA private keys | HSM (PQMI) | Born in the HSM; only the public key / PEM leave |
| Root / client CA private keys | `certs/ca/{name}.p12` (`PKCS12_PASSWORD`) | Software PKCS#12 |
| Device ML-DSA-65 seed | On-chip NV (32 B) | Not generated here; INIT LAB signs `CLIENT CSR` into `certs/client/` or `certs/client2/` |
| QuKayDee SAE private keys | CryptoServer after import | Generated by openssl / QuKayDee scripts, then imported |
| KME server CA truststore | `certs/qkd/qkd-server-ca.p12` | Public only; not created by CertGenerator |

## Layout after a default run

```text
certs/
  ca/
    root-ca.p12        root-ca.pem
    client_ca.p12      client_ca.pem
  Alice.pem            Bob.pem  Carol.pem
  user/
    user-cert.pem      user-key.pem   user.p12
  client/              client2/       # INIT LAB writes the device leaf here
  qkd/*-client.p12     # imported if present; not deleted
```
