# One-time-pad keychain

All controlled TLS signing identities and both CAs use ML-DSA-65 (NIST category 3). The device persists a 32-byte seed, keeps its 108 KiB arena and 16 KiB stack, and stores certificates in flash pages 20–21 (16 KiB).

QKD-backed one-time-pad keychain: a TrustZone STM32U535 device stores pads on TROPIC01.
The device is a TLS client and connects to **two** Java applications over USB CDC:
**USER** (UserApp: encrypt / decrypt / manage) and **SAE** (SaeNode:
provision / QKD fill). UserApp is not an SAE. CDC bytes are framed (`0x00` command,
`0x01` Secure payload); see [COMMUNICATION.md](stm32u535-trustzone-usb/docs/COMMUNICATION.md).

## Contents

- [Layout](#layout)
- [Lab stack](#lab-stack)
- [Firmware](#firmware)
- [Java applications](#java-applications)
- [Requirements](#requirements)
- [Security guarantees](#security-guarantees)
- [License](#license)

## Layout

| Path | Role |
| --- | --- |
| [`JAVA_APPS/`](JAVA_APPS/README.md) | SaeNode (SAE), UserApp (USER), CertGenerator (lab only), LabSwitch (lab only), se-bench |
| [`stm32u535-trustzone-usb/`](stm32u535-trustzone-usb/README.md) | SE firmware (CubeIDE `SE_firmware`) + host `se_host` |
| [`ultimaco/`](ultimaco/hsm-simulator/README.md) | Drop-in location for Utimaco HSM + Quantum Protect SDKs |
| [`scripts/`](scripts/) | `run-all.sh`, `java.sh`, `host.sh`, `hsm.sh`, `lab-run.py` |

USB console syntax: [`stm32u535-trustzone-usb/docs/COMMANDS.md`](stm32u535-trustzone-usb/docs/COMMANDS.md). TLS / LV framing: [`docs/COMMUNICATION.md`](stm32u535-trustzone-usb/docs/COMMUNICATION.md).

## Lab stack

Start the Windows HSM simulator yourself (`cs_sim.bat` — [JAVA_APPS HSM setup](JAVA_APPS/README.md#hsm-setup)). Then from this repo root:

```bash
./run-all.sh
```

That checks the HSM (one-time `csadm` setup if needed), runs CertGenerator, builds `se_host`, migrates the node databases, and opens a tmux session with two Tropic models, two simulated keychains (`se_host`), two SAE nodes, two UserApps, and LabSwitch. Details: [`RUN_ALL.md`](RUN_ALL.md).

## Firmware

Silicon (TS13 DevKit): CubeIDE build and flash — [`stm32u535-trustzone-usb/docs/HOW_TO_RUN.md`](stm32u535-trustzone-usb/docs/HOW_TO_RUN.md).

Host model (no board): [`stm32u535-trustzone-usb/host/README.md`](stm32u535-trustzone-usb/host/README.md).

The device enumerates as USB CDC ACM. Arm TLS with `PROVISION` (SAE) / `ENCRYPT` / `DECRYPT` / `MANAGE <unix>` (USER) — PIN and payloads ride inside TLS after the handshake. `HELP` lists console names.

After production pairing, the pairing private key stays in the token. Before any MCU erase or reflash you must run UserApp `PAIRING EXPORT`. Without that export, L3 pairing is lost. After the erase, UserApp `INIT PROD` can reuse `pairing-key.hex` and finish enrollment. Standalone `PAIRING LOAD` restores L3 only.

## Java applications

**USER** = [`UserApp`](JAVA_APPS/modules/user-app/README.md). **SAE** = [`SaeNode`](JAVA_APPS/modules/sae-node/README.md). They are different processes; only one may open CDC. Operator SELECT / CONFIRM / NOTIFY is SaeNode stdin.

Working directory for Maven is `JAVA_APPS` (so `certs/` and `env/` resolve). Wrappers from the repo root:

```bash
scripts/java.sh certgen
scripts/java.sh node env/node-1.env
scripts/java.sh userapp
```

Or source `env/hsm.env` plus the process env file and run `mvn exec:java` as documented in each app README.

Deployment design and install steps (user site, and one SAE; the second SAE is the same design): [`diagrams/deployment.drawio`](diagrams/deployment.drawio).

## Requirements

- Java 21, Maven, SQLite (local file per SAE node)
- Python 3, cmake, a C compiler, make, tmux, git (lab stack)
- STM32CubeIDE + STM32CubeProgrammer (silicon)
- Utimaco SDKs under `ultimaco/` and JCE jars under `JAVA_APPS/vendor/` (not committed)

## Security guarantees

This repository is a demonstration. It is provided "as is", without warranty of any kind, express or implied. The author does not warrant that the code is correct or secure, and accepts no responsibility for its use. You should review the implementation yourself and decide whether it is suitable for your purposes.

## License

Original code in this repository is Apache-2.0. See [`LICENSE.txt`](LICENSE.txt). That file also lists the Java dependencies (MIT or Apache-2.0 at runtime), the MIT qukaydee certificate scripts, and the Utimaco SDKs, which are proprietary and not committed.

The firmware tree is separate. Original code there is Apache-2.0. The Secure image links wolfSSL and is conveyed under GPLv3. The NonSecure image links USBX and stays under the Microsoft terms. HAL, CMSIS, libtropic, and nanopb keep their own terms. See [`stm32u535-trustzone-usb/LICENSE.txt`](stm32u535-trustzone-usb/LICENSE.txt).
