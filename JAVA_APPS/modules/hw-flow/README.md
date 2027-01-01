# hw-flow — whole-flow system test

Opt-in process-level test. It starts two real `Node` JVMs and two tokens, enrolls with `ChipSession`, provisions through the SAE operator stdin, then encrypts on one token and decrypts on the other.

Default `mvn test` skips this module. Stop `./run-all.sh` first: the test binds the same RMI ports (`2010` / `2020`).

SAE databases are temporary SQLite files under the JUnit temp directory. The test never opens `JAVA_APPS/data/qkd-sae-N.db`.

## What runs

`WholeFlowTest`: enroll both tokens, `PEER ADD`, provision SAE 1 then SAE 2, encrypt on A, decrypt on B, both temp DBs empty after the peer delivery.

`HW_FLOW_HW_PORT` selects the token backend:

- Unset: both tokens are `se_host`. The run does not open a real CDC device.
- Set: token A stays `se_host`, token B is the board. `auto` scans for USB `0483:5710`. If the board is missing, the test fails immediately.

Enrollment is `INIT LAB` only: local client-CA cert, no `PAIRING`, factory SH0 stays. `INIT PROD` is not used. An already provisioned token is reset with `OWNER REPLACE`, then `INIT LAB`. `OWNER REPLACE` tries the lab passwords `qwertzui` and `asdfghjk`; any other password fails the test. An already initted token without ML-KEM continues `INIT LAB`. A leftover peer nickname is removed and added again. `OWNER REPLACE` keeps an existing pairing key.

USB work uses [`ChipSession`](../user-app/src/main/java/fel/cvut/userapp/ChipSession.java) (`INIT LAB`, `PEER ADD`, `ENCRYPT` / `DECRYPT`). SAE processes start through `scripts/java.sh node`. Simulated tokens start through `scripts/host.sh model` and `scripts/host.sh se-host` on private ports `29100+` and PTYs `/tmp/hw-flow-tty-N`. Flyway is `JAVA_APPS/migrate.sh` against the temp env copies. The HSM gate is `scripts/hsm.sh`.

Each SAE owns USB alone. Changing `USB_SERIAL_PORT` restarts that SAE JVM so the CDC port is freed.

## How to run

HSM simulator up, CertGenerator already done, `./run-all.sh` stopped.

Host only (`se_host` + `se_host`):

```bash
# from the repo root; sources env/userapp-1.env and sets HW_FLOW=1
HW_FLOW_PIN='your-8-to-16-char-pin' scripts/hw-flow.sh
```

```bash
set -a
source JAVA_APPS/env/userapp-1.env
set +a
export HW_FLOW=1 HW_FLOW_PIN='your-8-to-16-char-pin'
mvn -f JAVA_APPS/pom.xml -pl modules/hw-flow -am install -Dhw.flow.skip=true
mvn -f JAVA_APPS/pom.xml -pl modules/hw-flow -Dgroups=system test
```

Hardware (token A stays `se_host`; token B is the board). The board must be plugged in:

```bash
HW_FLOW_PIN='your-8-to-16-char-pin' HW_FLOW_HW_PORT=auto scripts/hw-flow.sh
```

`HW_FLOW_HW_PORT` may also be a pinned CDC path.

| Variable | Role |
| --- | --- |
| `HW_FLOW=1` | Turns the module on (`skipTests` is otherwise true) |
| `HW_FLOW_PIN` | Tropic PIN for `INIT LAB` and `ENCRYPT` / `DECRYPT` (8–16 printable ASCII) |
| `HW_FLOW_HW_PORT` | Unset: host only. Set: CDC path or `auto` for token B |
| `USERAPP_OWNER_P12_PASSWORD` | Owner PKCS#12 password; also used for `INIT LAB` on a fresh token |
| `USERAPP_CLIENT_CA_P12_PASSWORD` | Client CA PKCS#12 used by `INIT LAB` |

`scripts/hw-flow.sh` builds `se_host` when it is missing (`scripts/host.sh prepare`). Pad write on silicon takes minutes; the test allows up to 15 minutes per provision.
