#!/usr/bin/env bash
# Живой туннель AmneziaWG 3.1 на одной машине: сервером служит sing-box-lx, а конфиг клиента
# строит сам Switchyard из .conf. Проверяется, что данные проходят, а с чужим ключом защиты
# заголовков или без параметров 3.x рукопожатия нет.
# Нужны: SINGBOX (linux-сборка sing-box-lx), go, curl, python3. Запуск из корня репозитория.
set -euo pipefail
SB="${SINGBOX:?укажи SINGBOX: путь к sing-box-lx для Linux}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
D="$(mktemp -d)"
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy NO_PROXY no_proxy

"$SB" generate wg-keypair > "$D/srv.keys"; "$SB" generate wg-keypair > "$D/cli.keys"
SPRIV=$(awk '/[Pp]rivate/{print $NF}' "$D/srv.keys"); SPUB=$(awk '/[Pp]ublic/{print $NF}' "$D/srv.keys")
CPRIV=$(awk '/[Pp]rivate/{print $NF}' "$D/cli.keys"); CPUB=$(awk '/[Pp]ublic/{print $NF}' "$D/cli.keys")
PSK=$("$SB" generate rand --base64 32); HPK=$("$SB" generate rand --base64 32); OTHER=$("$SB" generate rand --base64 32)

cat > "$D/client.conf" <<CONF
[Interface]
Address = 10.8.1.7/32
PrivateKey = $CPRIV
MTU = 1376
Jc = 4
Jmin = 10
Jmax = 50
S1 = 55
S2 = 42
S3 = 40
S4 = 12
H1 = 1
H2 = 2
H3 = 3
H4 = 4
HeaderProtectionKey = $HPK
ContentPaddingAddition = 10-100
RekeyAfterTime = 100-120
RekeyTimeout = 3-7
RejectAfterTime = 150-180
KeepaliveTimeout = 5-15
MaxHandshakeAttempts = 15-20
RandomTrailers = on
DisableCookies = on

[Peer]
PublicKey = $SPUB
PresharedKey = $PSK
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 127.0.0.1:51999
PersistentKeepalive = 25-35
CONF

cat > "$D/server.json" <<JSON
{"log":{"level":"warn"},
 "endpoints":[{"type":"wireguard","tag":"srv","system":false,"mtu":1376,"listen_port":51999,"address":["10.8.1.1/24"],"private_key":"$SPRIV",
   "jc":4,"jmin":10,"jmax":50,"s1":55,"s2":42,"s3":40,"s4":12,"h1":1,"h2":2,"h3":3,"h4":4,
   "header_protection_key":"$HPK","content_padding_addition":"10-100","random_trailers":true,"disable_cookies":true,
   "peers":[{"public_key":"$CPUB","pre_shared_key":"$PSK","allowed_ips":["10.8.1.7/32"]}]}],
 "outbounds":[{"type":"direct","tag":"direct"}],
 "route":{"rules":[{"ip_cidr":["192.0.2.50/32"],"action":"route-options","override_address":"127.0.0.1","override_port":18080}],"final":"direct"}}
JSON

# what the client needs next to its config
mkdir -p "$D/rules" "$D/www"
for f in direct-apps vpn-apps direct-domains vpn-domains; do echo '{"version":3,"rules":[]}' > "$D/rules/$f.json"; done
cp "$ROOT"/rules/*.srs "$D/rules/"
(cd "$ROOT" && go run ./tests/tunnel/gen -conf "$D/client.conf" -out "$D/client.json")
python3 - "$D" "$OTHER" <<'PY'
import json, sys
d, other = sys.argv[1], sys.argv[2]
c = json.load(open(d + "/client.json"))
wrong = json.loads(json.dumps(c)); wrong["endpoints"][0]["header_protection_key"] = other
json.dump(wrong, open(d + "/client-wrong.json", "w"))
old = json.loads(json.dumps(c)); ep = old["endpoints"][0]
for k in ("header_protection_key", "content_padding_addition", "rekey_after_time", "rekey_timeout", "reject_after_time",
          "keepalive_timeout", "max_handshake_attempts", "random_trailers", "disable_cookies"):
    ep.pop(k, None)
ep["peers"][0]["persistent_keepalive_interval"] = 25
json.dump(old, open(d + "/client-old.json", "w"))
PY

echo "hello through the tunnel" > "$D/www/index.html"
head -c 3000000 /dev/urandom > "$D/www/blob.bin"
(cd "$D/www" && exec python3 -m http.server 18080 --bind 127.0.0.1 > "$D/http.log" 2>&1) & PIDS+=($!)
"$SB" run -c "$D/server.json" > "$D/server.log" 2>&1 & PIDS+=($!)

fetch() { curl -s -m "$1" --socks5-hostname 127.0.0.1:2081 "http://192.0.2.50:8080/$2"; }
client() { "$SB" run -c "$D/$1" -D "$D" > "$D/$1.log" 2>&1 & CLIENT=$!; PIDS+=($CLIENT); }
stop_client() { kill "$CLIENT" 2>/dev/null || true; wait "$CLIENT" 2>/dev/null || true; }
fail() { echo "FAIL: $1"; for f in "$D"/*.log; do echo "--- $f"; tail -15 "$f"; done; exit 1; }

echo "1. клиент Switchyard и сервер AmneziaWG 3.1"
client client.json
ok=""
for _ in $(seq 1 20); do
  if [ "$(fetch 5 "" || true)" = "hello through the tunnel" ]; then ok=1; break; fi
  sleep 0.5
done
[ -n "$ok" ] || fail "запрос через туннель не прошёл"
want=$(sha256sum "$D/www/blob.bin" | cut -d' ' -f1)
got=$(fetch 120 blob.bin | sha256sum | cut -d' ' -f1)
[ "$want" = "$got" ] || fail "3 МБ через туннель пришли с искажениями"
echo "   данные проходят, 3 МБ пришли без искажений"
stop_client

echo "2. чужой ключ защиты заголовков"
client client-wrong.json; sleep 2
[ -z "$(fetch 6 "" || true)" ] || fail "с чужим HeaderProtectionKey туннель поднялся"
echo "   ответа нет, как и должно быть"
stop_client

echo "3. без параметров 3.x"
client client-old.json; sleep 2
[ -z "$(fetch 6 "" || true)" ] || fail "без параметров 3.x туннель поднялся"
echo "   ответа нет, как и должно быть"
stop_client
echo "Туннель AmneziaWG 3.1: все три проверки прошли"
