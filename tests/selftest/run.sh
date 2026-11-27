#!/bin/bash
# Прогон автопроверки (tools/Switchyard-Test.ps1) без Windows: поверх службы-имитации.
# Нужны pwsh, python3 и собранный switchyard-dev: go build -o switchyard-dev .
#   SINGBOX=/путь/к/sing-box bash tests/selftest/run.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
DATA="$(mktemp -d)"
./switchyard-dev -data "$DATA" -install . -box "${SINGBOX:-}" > "$DATA/url.txt" 2>&1 &
DEV=$!
trap 'kill $DEV 2>/dev/null || true' EXIT
for i in $(seq 1 50); do [ -s "$DATA/url.txt" ] && break; sleep 0.1; done
python3 - "$(head -1 "$DATA/url.txt")" <<'PY'
import json, re, sys, urllib.request
port, token = re.search(r":(\d+)/#t=(\w+)", sys.argv[1]).groups()
body = json.dumps({"name": "sample.conf", "text": open("testdata/sample.conf").read()}).encode()
req = urllib.request.Request(f"http://127.0.0.1:{port}/api/config", data=body, headers={"Content-Type": "application/json", "X-Switchyard-Token": token})
urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req).read()
PY
NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 SY_DATA="$DATA" pwsh -NoProfile -File tools/Switchyard-Test.ps1 -Mock tests/selftest/mock.ps1 -Yes -Report "$DATA/report.txt"
