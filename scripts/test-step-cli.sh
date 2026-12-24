#!/usr/bin/env bash
# Tests the CA with the real step CLI: bootstrap, certificate, token, sign,
# renew, rekey, revoke, using JWK and X5C provisioners.
#
# Usage (Linux or WSL): scripts/test-step-cli.sh <path to ca-manager>
# The step CLI is downloaded in a pinned version and checked by checksum.
set -euo pipefail

manager=$(realpath "${1:?path to ca-manager is missing}")
. "$(dirname "$(realpath "$0")")/test-lib.sh"
step=$(fetch_step)
start_manager "$manager" 19200-19209
ca=$(api POST /cas '{"name":"Step CLI","description":"","organization":"Test","country":"DE",
  "dnsNames":["localhost","127.0.0.1"],"port":0,"keyType":"EC-P256","rootValidityDays":3650,
  "intermediateValidityDays":1825,"defaultCertHours":24,"maxCertHours":720,"rootMode":"generate",
  "acme":true,"ssh":false,"autostart":false,"startNow":true}')
id=$(j 'd["ca"]["id"]' <<<"$ca")
url=$(j 'd["ca"]["url"]' <<<"$ca")
api POST "/cas/$id/provisioners" '{"provisioner":{"type":"JWK","name":"ops@test"},"jwkPassword":""}' |
  j 'd["jwkPassword"]' >"$work/pw"

export STEPPATH=$work/step
cd "$work"
serial() { "$step" certificate inspect --format json "$1" | j 'd["serial_number"]'; }
jwk=(--provisioner ops@test --provisioner-password-file pw)

"$step" ca bootstrap --ca-url "$url" --fingerprint "$(j 'd["ca"]["rootFingerprint"]' <<<"$ca")" 2>"$err"
"$step" ca health | grep -qx ok
"$step" ca roots roots.pem -f 2>"$err"
"$step" ca federation federation.pem -f 2>"$err"
"$step" ca provisioner list | j '[p["type"] for p in d] == ["ACME", "JWK"]'
ok "bootstrap, health, roots, federation, provisioner list"

"$step" ca certificate svc.test a.crt a.key --san svc.test --san 10.1.2.3 --not-after 2h "${jwk[@]}" 2>"$err"
"$step" certificate verify a.crt --roots roots.pem --host 10.1.2.3
# The step CLI prints "names" in random order.
"$step" certificate inspect --format json a.crt |
  j 'd["subject"]["common_name"] == ["svc.test"] and sorted(d["names"]) == ["10.1.2.3", "svc.test"]'
ok "certificate"

old=$(serial a.crt)
"$step" ca renew --force a.crt a.key 2>"$err"
[ "$(serial a.crt)" != "$old" ]
"$step" ca renew --force --mtls=false a.crt a.key 2>"$err"
"$step" certificate verify a.crt --roots roots.pem --host svc.test
ok "renew (mTLS and token)"

key=$(cat a.key)
"$step" ca rekey --force a.crt a.key 2>"$err"
[ "$(cat a.key)" != "$key" ]
"$step" certificate verify a.crt --roots roots.pem --host svc.test
ok "rekey"

token=$("$step" ca token b.test "${jwk[@]}" 2>"$err")
"$step" ca certificate --token "$token" b.test b.crt b.key 2>"$err"
fails "already been used\|already used" "$step" ca certificate --token "$token" b.test c.crt c.key
ok "token (valid only once)"

"$step" certificate create --csr --no-password --insecure d.test d.csr d.key 2>"$err"
"$step" ca sign d.csr d.crt "${jwk[@]}" 2>"$err"
"$step" certificate verify d.crt --roots roots.pem
ok "sign"

"$step" ca revoke --cert a.crt --key a.key >/dev/null 2>"$err"
fails "revoked" "$step" ca renew --force a.crt a.key
token=$("$step" ca token --revoke "${jwk[@]}" "$(serial b.crt)" 2>"$err")
"$step" ca revoke --reasonCode 1 --token "$token" "$(serial b.crt)" >/dev/null 2>"$err"
fails "revoked" "$step" ca renew --force b.crt b.key
api GET "/cas/$id/certificates?status=revoked" | j 'd["total"] == 2'
ok "revoke (certificate and token)"

api POST "/cas/$id/provisioners" \
  "{\"provisioner\":{\"type\":\"X5C\",\"name\":\"büro\",\"details\":{\"X5C\":{\"roots\":[\"$(base64 -w0 roots.pem)\"]}}}}" >/dev/null
"$step" ca certificate x.test x.crt x.key --provisioner büro --x5c-cert d.crt --x5c-key d.key 2>"$err"
"$step" certificate verify x.crt --roots roots.pem --host x.test
fails "" "$step" ca certificate y.test y.crt y.key --provisioner büro --x5c-cert a.crt --x5c-key a.key
ok "X5C"

api PUT "/cas/$id/policy" '{"policy":{"x509":{"allow":{"dns":["*.ok.test"]}}}}' >/dev/null
"$step" ca certificate a.ok.test p.crt p.key "${jwk[@]}" 2>"$err"
fails "CA policy" "$step" ca certificate a.denied.test q.crt q.key "${jwk[@]}"
ok "Policy"
echo "All step CLI checks passed."
