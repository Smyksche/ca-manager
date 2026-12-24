#!/usr/bin/env bash
# Tests the ACME server with real clients: step CLI (http-01), lego (dns-01
# with a wildcard) and Caddy (tls-alpn-01): issue, renew, revoke.
#
# Usage (Linux or WSL): scripts/test-acme.sh <path to ca-manager>
# Everything runs in its own network namespace with its own DNS server; ports
# 53, 80 and 443 of the system are not touched.
set -euo pipefail
manager=$(realpath "${1:?path to ca-manager is missing}")
. "$(dirname "$(realpath "$0")")/test-lib.sh"

step=$(fetch_step)
lego=$(fetch lego 5.10.3 7cc659e72831edb002a772269b8c23eddb258f620ab2b3406bda52ea3223aa24 \
  https://github.com/go-acme/lego/releases/download/v5.10.3/lego_v5.10.3_linux_amd64.tar.gz lego)
caddy=$(fetch caddy 2.11.9 5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb \
  https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_amd64.tar.gz caddy)

if [ -z "${ACME_NETNS:-}" ]; then
  if unshare -rnm ip link set lo up 2>/dev/null; then
    ACME_NETNS=1 unshare -rnm bash "$0" "$manager"
  else # Without permission to create namespaces (e.g. GitHub Actions), use sudo.
    sudo env ACME_NETNS=1 XDG_CACHE_HOME="${XDG_CACHE_HOME:-$HOME/.cache}" \
      unshare -nm bash "$0" "$manager"
  fi
  exit
fi
ip link set lo up
cd "$work"
export HOME=$work STEPPATH=$work/step

# DNS server: A records point to 127.0.0.1, TXT records come from the file txt.
touch txt
cat >dns.py <<'PY'
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 53))
while True:
    q, peer = s.recvfrom(1500)
    labels, i = [], 12
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode().lower())
        i += 1 + q[i]
    end, name = i + 5, ".".join(labels)
    kind = struct.unpack(">H", q[i + 1:i + 3])[0]
    data = []
    if kind == 1 and name.endswith(".test"):
        data = [bytes([127, 0, 0, 1])]
    elif kind == 16:
        entries = [l.split() for l in open("txt")]
        data = [bytes([len(v)]) + v.encode() for n, v in entries if n.rstrip(".") == name]
    head = q[:2] + b"\x81\x80" + struct.pack(">HHHH", 1, len(data), 0, 0)
    rr = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 0, len(d)) + d for d in data)
    s.sendto(head + q[12:end] + rr, peer)
PY
python3 dns.py 2>dns.log &
pids+=($!)
echo "nameserver 127.0.0.1" >resolv.conf
mount --bind resolv.conf /etc/resolv.conf
until_ok getent hosts ca.test

start_manager "$manager" 19210-19219
ca=$(api POST /cas '{"name":"ACME","description":"","organization":"Test","country":"DE",
  "dnsNames":["ca.test"],"port":0,"keyType":"EC-P256","rootValidityDays":3650,
  "intermediateValidityDays":1825,"defaultCertHours":24,"maxCertHours":720,"rootMode":"generate",
  "acme":true,"ssh":false,"autostart":false,"startNow":true}')
id=$(j 'd["ca"]["id"]' <<<"$ca")
url=$(j 'd["ca"]["url"]' <<<"$ca")
serial() { "$step" certificate inspect --format json "$1" | j 'd["serial_number"]'; }
revoked() { # number of certificates revoked via ACME
  api GET "/cas/$id/certificates?status=revoked" |
    j "sum(c['revocation'].get('acme', False) for c in d['items']) == $1"
}

"$step" ca bootstrap --ca-url "$url" --fingerprint "$(j 'd["ca"]["rootFingerprint"]' <<<"$ca")" 2>"$err"
"$step" ca root roots.pem -f 2>"$err"

# ---- step CLI: http-01
"$step" ca certificate web.test s.crt s.key --san www.web.test --provisioner acme >"$err" 2>&1
"$step" certificate verify s.crt --roots roots.pem --host www.web.test
old=$(serial s.crt)
"$step" ca renew --force s.crt s.key 2>"$err"
[ "$(serial s.crt)" != "$old" ]
"$step" ca revoke --cert s.crt --key s.key >"$err" 2>&1
ok "step CLI: http-01, renew, revoke"

# ---- lego: dns-01 with wildcard
cat >hook.sh <<'SH'
#!/bin/sh
case $1 in
present) echo "$2 $3" >>"$TXT" ;;
cleanup) grep -v " $3\$" "$TXT" >"$TXT.new" || true; cat "$TXT.new" >"$TXT" ;;
esac
SH
chmod +x hook.sh
export TXT=$work/txt EXEC_PATH=$work/hook.sh EXEC_SEQUENCE_INTERVAL=1 EXEC_POLLING_INTERVAL=1
export LEGO_CA_CERTIFICATES=$work/roots.pem
lego() { "$lego" "$@" --server "$url/acme/acme/directory" --path "$work/lego" >"$err" 2>&1; }
order=(run --accept-tos --email test@example.test --dns exec --dns.propagation.wait 1ms
  -d "*.lego.test" -d lego.test)
lego "${order[@]}"
crt=$(ls lego/certificates/*.crt | head -n 1)
"$step" certificate verify "$crt" --roots roots.pem --host egal.lego.test
"$step" certificate verify "$crt" --roots roots.pem --host lego.test
old=$(serial "$crt")
lego "${order[@]}" --renew-force --no-random-sleep
[ "$(serial "$crt")" != "$old" ]
lego certificates revoke --email test@example.test --cert.name "*.lego.test" --reason 4
revoked 1
ok "lego: dns-01 with wildcard, renew, revoke"

# ---- Caddy: tls-alpn-01
cat >Caddyfile <<CADDY
{
	acme_ca $url/acme/acme/directory
	acme_ca_root roots.pem
	renew_interval 1s
	renewal_window_ratio 0.9999
	admin off
	auto_https disable_redirects
	storage file_system $work/caddy
}
caddy.test {
	tls {
		issuer acme {
			disable_http_challenge
		}
	}
	respond "hallo"
}
CADDY
"$caddy" run --config Caddyfile >caddy.log 2>&1 &
pids+=($!)
web() { curl -fsS --cacert roots.pem https://caddy.test/ | grep -qx hallo; }
served() { "$step" certificate inspect --format json --roots roots.pem https://caddy.test | j 'd["serial_number"]'; }
until_ok web
old=$(served)
renewed() { [ "$(served)" != "$old" ]; }
until_ok renewed
web
grep -q '"challenge_type":"tls-alpn-01"' caddy.log
ok "Caddy: tls-alpn-01, renew"

# ---- The policy already applies to the order; the client shows the reason.
api PUT "/cas/$id/policy" '{"policy":{"x509":{"allow":{"dns":["*.ok.test"]}}}}' >/dev/null
"$step" ca certificate a.ok.test p.crt p.key --provisioner acme >"$err" 2>&1
fails "CA policy" "$step" ca certificate a.denied.test q.crt q.key --provisioner acme
ok "Policy"
echo "All ACME client checks passed."
