#!/bin/bash
# Собирает switchyard.exe и установщик. Нужны: Go, rsrc, makensis, python3 с Pillow, распакованный sing-box-lx для Windows.
# Запуск: SINGBOX_DIR=/путь/к/sing-box-windows-amd64 VERSION=1.3.0 bash build/make.sh
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${VERSION:-1.3.0}"
SINGBOX_DIR="${SINGBOX_DIR:?папка с sing-box.exe и libcronet.dll}"
export PATH="$PATH:/usr/local/go/bin"
# rsrc кладёт в программу значок и манифест: go install github.com/akavel/rsrc@latest
RSRC="${RSRC:-$(go env GOPATH)/bin/rsrc}"

python3 build/icons.py build/icons >/dev/null
cp build/icons/favicon.png internal/ui/assets/favicon.png
"$RSRC" -arch amd64 -ico build/icons/app.ico -manifest build/switchyard.manifest -o rsrc_windows_amd64.syso

STAGE=build/stage
rm -rf "$STAGE" && mkdir -p "$STAGE/ps" "$STAGE/rules" "$STAGE/tools" build/out
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-H windowsgui -s -w -X main.version=$VERSION" -o "$STAGE/switchyard.exe" .
cp "$SINGBOX_DIR/sing-box.exe" "$SINGBOX_DIR/libcronet.dll" "$STAGE/"
cp "$SINGBOX_DIR/LICENSE" "$STAGE/LICENSE-sing-box.txt"
cp rules/geosite-ru.srs rules/geoip-ru.srs "$STAGE/rules/"
cp build/icons/app.ico "$STAGE/app.ico"
# Windows PowerShell 5.1 читает кириллицу в скриптах только при наличии метки UTF-8 (BOM)
python3 - "$STAGE" <<'PY'
import sys
stage = sys.argv[1]
for src, dst in (("ps/firewall.ps1", "ps/firewall.ps1"), ("ps/fw.ps1", "ps/fw.ps1"), ("build/README.txt", "README.txt"),
                 ("tools/Switchyard-Test.ps1", "tools/Switchyard-Test.ps1"), ("tools/Run-Test.cmd", "tools/Run-Test.cmd")):
    text = open(src, encoding="utf-8-sig").read().replace("\r\n", "\n")
    mark = b"" if dst.endswith(".cmd") else b"\xef\xbb\xbf"  # a batch file must start with its first command
    open(f"{stage}/{dst}", "wb").write(mark + text.replace("\n", "\r\n").encode("utf-8"))
PY
OUT="$(pwd)/build/out/Switchyard-Setup-$VERSION.exe"
makensis -V2 -INPUTCHARSET UTF8 -DVERSION="$VERSION" -DSTAGE="$(pwd)/$STAGE" -DOUT="$OUT" build/installer.nsi
ls -la "$OUT"
