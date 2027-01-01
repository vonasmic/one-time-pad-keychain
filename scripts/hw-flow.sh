#!/usr/bin/env bash
# Opt-in whole-flow system test. Default mvn test does not run this.
set -euo pipefail
# shellcheck source=common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

need_cmd mvn
[[ -f "$JAVA_DIR/env/userapp-1.env" ]] || die "missing $JAVA_DIR/env/userapp-1.env"
[[ -n "${HW_FLOW_PIN:-}" ]] || die "set HW_FLOW_PIN (Tropic PIN, 8-16 printable ASCII)"

set -a
source_env "$JAVA_DIR/env/userapp-1.env"
set +a
export HW_FLOW=1
# Utimaco CryptoServer extracts its native library into XDG_RUNTIME_DIR when set.
# Fall back to java.io.tmpdir when that directory is missing.
if [[ -n "${XDG_RUNTIME_DIR:-}" && ! -d "$XDG_RUNTIME_DIR" ]]; then
  unset XDG_RUNTIME_DIR
fi

if [[ ! -x "$SE_DIR/host/tropic_model/build/se_host" ]]; then
  "$SCRIPTS/host.sh" prepare
fi

cd "$JAVA_DIR"
mvn -q -pl modules/hw-flow -am install -Dhw.flow.skip=true
exec mvn -pl modules/hw-flow -Dgroups=system test "$@"
