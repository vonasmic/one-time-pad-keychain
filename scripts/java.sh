#!/usr/bin/env bash
# Java SAE apps: certgen, migrate, node, userapp, pins (spkiSha384 in env/sae-nodes.json).
# lab-node / lab-userapp wrap those apps for the run-all tmux panes.
set -euo pipefail
# shellcheck source=common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

compile() {
  log "mvn install (JAVA_APPS)"
  cd "$JAVA_DIR"
  mvn -q install -DskipTests
}

# Sibling modules are not on Maven Central; install the module subgraph into ~/.m2.
# Do not pass -am to exec:java — that also binds exec to java-tls-parent (no mainClass).
install_module_deps() {
  local module="$1"
  cd "$JAVA_DIR"
  mvn -q -pl ":${module}" -am install -DskipTests
}

run_module() {
  local module="$1"
  shift
  cd "$JAVA_DIR"
  exec mvn -q -pl ":${module}" "$@" exec:java
}

ensure_env_files() {
  [[ -f "$JAVA_DIR/env/hsm.env" ]] || die "missing $JAVA_DIR/env/hsm.env"
  [[ -f "$JAVA_DIR/env/node-1.env" ]] || die "missing $JAVA_DIR/env/node-1.env"
  [[ -f "$JAVA_DIR/env/node-2.env" ]] || die "missing $JAVA_DIR/env/node-2.env"
  if [[ ! -f "$JAVA_DIR/env/userapp-1.env" ]]; then
    if [[ -f "$JAVA_DIR/env/userapp.env" ]]; then
      log "creating env/userapp-1.env from env/userapp.env"
      cp "$JAVA_DIR/env/userapp.env" "$JAVA_DIR/env/userapp-1.env"
    else
      log "creating env/userapp-1.env from example"
      cp "$JAVA_DIR/env/example/userapp.env.example" "$JAVA_DIR/env/userapp-1.env"
    fi
  fi
  if [[ ! -f "$JAVA_DIR/env/userapp-2.env" ]]; then
    log "creating env/userapp-2.env for client-2"
    cat >"$JAVA_DIR/env/userapp-2.env" <<'EOF'
# UserApp 2 — keychain /tmp/ttyACM-se2. See modules/user-app/README.md.
USB_SERIAL_PORT=/tmp/ttyACM-se2
USERAPP_OWNER_P12=user/user.p12
USERAPP_OWNER_P12_PASSWORD=
USERAPP_OWNER_CERT=user/user-cert.pem
USERAPP_OWNER_KEY=user/user-key.pem
USERAPP_DEVICE_CERT=client2/client-cert.pem
USERAPP_CLIENT_CA_P12=ca/client_ca.p12
USERAPP_CLIENT_CA_P12_PASSWORD=
USERAPP_SAE_CA=ca/root-ca.pem
EOF
  fi
}

certgen() {
  ensure_env_files
  log "CertGenerator"
  cd "$JAVA_DIR"
  source_env env/hsm.env
  source_env env/certgen.env
  install_module_deps cert-generator
  (run_module cert-generator)
  pins
}

# spkiSha384 pins of the SAE directory (env/sae-nodes.json) from certs/{name}.pem. Rewritten
# only when a leaf changed; run after CertGenerator and before every node start.
pins() {
  python3 "$SCRIPTS/rmi-pins.py" --java-dir "$JAVA_DIR"
}

migrate() {
  ensure_env_files
  log "Flyway migrate node-1 / node-2"
  "$JAVA_DIR/migrate.sh" env/node-1.env
  "$JAVA_DIR/migrate.sh" env/node-2.env
}

node() {
  local env_file="${1:-}"
  [[ -n "$env_file" ]] || die "usage: java.sh node env/node-N.env"
  cd "$JAVA_DIR"
  source_env env/hsm.env
  source_env "$env_file"
  unset USB_LAB_FILE
  pins
  run_module sae-node
}

userapp() {
  local env_file="${1:-}"
  if [[ -z "$env_file" ]]; then
    if [[ -f "$JAVA_DIR/env/userapp-1.env" ]]; then
      env_file=env/userapp-1.env
    elif [[ -f "$JAVA_DIR/env/userapp.env" ]]; then
      env_file=env/userapp.env
    else
      die "missing env/userapp-1.env (or env/userapp.env)"
    fi
  fi
  cd "$JAVA_DIR"
  source_env "$env_file"
  unset USB_LAB_FILE
  run_module user-app
}

lab_file() {
  printf '%s\n' "${USB_LAB_FILE:-/tmp/otp-keychain-lab.json}"
}

# Lab panes: 1 → client-1 / SAE 1, 2 → client-2 / SAE 2. USER/SAE toggles USB owner
# for both clients at once (no CL switch). lab-run kills and restarts the node
# JVM so the serial port is freed; the node process does not read the lab file.
lab_node() {
  local which="${1:-1}"
  case "$which" in
    1|2) ;;
    *) die "usage: java.sh lab-node 1|2" ;;
  esac
  cd "$JAVA_DIR"
  source_env env/hsm.env
  source_env "env/node-${which}.env"
  local file client
  file="$(lab_file)"
  client="client-${which}"
  unset USB_LAB_FILE
  pins
  exec python3 -u "$SCRIPTS/lab-run.py" --lab "$file" --role node \
    --fixed-client "$client" -- \
    mvn -q -pl :sae-node exec:java
}

lab_userapp() {
  local which="${1:-1}"
  case "$which" in
    1|2) ;;
    *) die "usage: java.sh lab-userapp 1|2" ;;
  esac
  cd "$JAVA_DIR"
  local env_file="env/userapp-${which}.env"
  if [[ ! -f "$env_file" && "$which" == "1" && -f env/userapp.env ]]; then
    env_file=env/userapp.env
  fi
  source_env "$env_file"
  local file client
  file="$(lab_file)"
  client="client-${which}"
  unset USB_LAB_FILE
  exec python3 -u "$SCRIPTS/lab-run.py" --lab "$file" --role userapp \
    --fixed-client "$client" -- \
    mvn -pl :user-app exec:java
}

lab() {
  USB_LAB_FILE="$(lab_file)"
  export USB_LAB_FILE
  if [[ $# -gt 0 ]]; then
    run_module lab-switch -Dexec.args="$*"
  fi
  run_module lab-switch
}

# TSV: name, row, then arguments to this script. run-all.sh selects names.
list_panes() {
  printf '%s\n' \
    $'node-1\tsaes\tlab-node\t1' \
    $'node-2\tsaes\tlab-node\t2' \
    $'userapp-1\tuserapps\tlab-userapp\t1' \
    $'userapp-2\tuserapps\tlab-userapp\t2' \
    $'lab\tlab\tlab'
}

case "${1:-}" in
  compile) compile ;;
  certgen) certgen ;;
  migrate) migrate ;;
  pins) pins ;;
  node) shift; node "${1:-}" ;;
  userapp) shift; userapp "${1:-}" ;;
  lab-node) shift; lab_node "${1:-}" ;;
  lab-userapp) shift; lab_userapp "${1:-}" ;;
  lab) shift; lab "$@" ;;
  list-panes) list_panes ;;
  -h|--help|"")
    cat <<EOF
Usage: $(basename "$0") compile|certgen|migrate|pins|node ENV|userapp [ENV]|lab-node 1|2|lab-userapp 1|2|lab [CMD]|list-panes

userapp without ENV and lab-userapp 1 use env/userapp-1.env, or env/userapp.env if
env/userapp-1.env is missing. certgen creates a missing env/userapp-1.env from
env/userapp.env if present, otherwise from env/example/userapp.env.example.
EOF
    [[ -n "${1:-}" ]] || exit 1
    ;;
  *) die "unknown command: $1 (try --help)" ;;
esac
