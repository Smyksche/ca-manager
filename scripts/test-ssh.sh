#!/usr/bin/env bash
# Tests SSH certificates with real programs: step CLI, ssh and sshd. The server
# trusts the user CA and the revocation list, the client trusts the host CA.
#
# Usage (Ubuntu, also WSL): scripts/test-ssh.sh <path to ca-manager>
# Runs without root: sshd uses a free port and you sign in to your own account.
# If sshd is missing, the Ubuntu package is only unpacked, not installed.
set -euo pipefail

manager=$(realpath "${1:?path to ca-manager is missing}")
. "$(dirname "$(realpath "$0")")/test-lib.sh"
step=$(fetch_step)
sshd=/usr/sbin/sshd
if [ ! -x $sshd ]; then
  dir=${XDG_CACHE_HOME:-$HOME/.cache}/ca-manager/openssh-server
  if [ ! -x "$dir$sshd" ]; then
    mkdir -p "$work/deb" "$dir"
    # apt verifies the repository signature. sshd needs libwrap0 to start.
    (cd "$work/deb" && apt-get -qq download libwrap0 openssh-server)
    for deb in "$work"/deb/*.deb; do dpkg-deb -x "$deb" "$dir"; done
  fi
  sshd=$dir$sshd
  export LD_LIBRARY_PATH=$dir/usr/lib/x86_64-linux-gnu
fi

PORT=${PORT:-18091} start_manager "$manager" 19210-19219
ca=$(api POST /cas '{"name":"SSH","description":"","organization":"Test","country":"DE",
  "dnsNames":["localhost","127.0.0.1"],"port":0,"keyType":"EC-P256","rootValidityDays":3650,
  "intermediateValidityDays":1825,"defaultCertHours":24,"maxCertHours":720,"rootMode":"generate",
  "acme":false,"ssh":true,"autostart":false,"startNow":true}')
id=$(j 'd["ca"]["id"]' <<<"$ca")
public="http://127.0.0.1:$port/api/public/cas/$id/ssh"
api POST "/cas/$id/provisioners" '{"provisioner":{"type":"JWK","name":"ops","claims":{"ssh":{"enabled":true}}},"jwkPassword":""}' |
  j 'd["jwkPassword"]' >"$work/pw"

export STEPPATH=$work/step
cd "$work"
"$step" ca bootstrap --ca-url "$(j 'd["ca"]["url"]' <<<"$ca")" \
  --fingerprint "$(j 'd["ca"]["rootFingerprint"]' <<<"$ca")" 2>"$err"
me=$(id -un)
jwk=(--provisioner ops --provisioner-password-file pw)
new=(--no-password --insecure --no-agent --force)
serial() { ssh-keygen -L -f "$1" | sed -n 's/^ *Serial: //p'; }

"$step" ssh config --roots | grep -qxF "$(cut -d' ' -f1,2 < <(curl -fsS "$public/user_ca.pub"))"
"$step" ssh certificate host.test host --host "${jwk[@]}" "${new[@]}" 2>"$err"
"$step" ssh certificate "$me" user "${jwk[@]}" "${new[@]}" 2>"$err"
ssh-keygen -L -f host-cert.pub | grep -q "host certificate"
ssh-keygen -L -f user-cert.pub | grep -q "permit-pty"
ok "step ssh certificate (user and host)"

# sshd with a host certificate; trusts only the user CA.
sshd_port=${SSHD_PORT:-19222}
refresh() { curl -fsS -o krl.new "$public/revoked_keys.krl" && mv krl.new krl; }
refresh
curl -fsS -o user_ca.pub "$public/user_ca.pub"
cat >sshd_config <<CONF
Port $sshd_port
ListenAddress 127.0.0.1
HostKey $work/host
HostCertificate $work/host-cert.pub
TrustedUserCAKeys $work/user_ca.pub
RevokedKeys $work/krl
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
PidFile none
CONF
start_sshd() {
  "$sshd" -D -e -f "$work/sshd_config" 2>>sshd.log &
  sshd_pid=$!
  pids+=($sshd_pid)
  until_ok bash -c "exec 3<>/dev/tcp/127.0.0.1/$sshd_port"
}
start_sshd
echo "@cert-authority host.test $(curl -fsS "$public/host_ca.pub")" >known_hosts
# Sign in and run a command.
remote() { # ssh options
  # ssh uses the first value of an option, so the caller's options win.
  ssh -F none "$@" -p "$sshd_port" -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$work/known_hosts" \
    -o GlobalKnownHostsFile=none -o HostKeyAlias=host.test "$me@127.0.0.1" echo signed-in
}
own=(-o IdentitiesOnly=yes -o IdentityAgent=none -i)
[ "$(remote "${own[@]}" user 2>"$err")" = signed-in ]
ok "sign-in with a user certificate, host verified via @cert-authority"

fails "Host key verification failed" remote -o HostKeyAlias=other.test "${own[@]}" user
"$step" ssh certificate nobody stranger "${jwk[@]}" "${new[@]}" 2>"$err"
fails "Permission denied" remote "${own[@]}" stranger
ssh-keygen -q -t ed25519 -N "" -f plain
fails "Permission denied" remote "${own[@]}" plain
ok "wrong host, wrong username and key without certificate rejected"

eval "$(ssh-agent -s)" >/dev/null
pids+=("$SSH_AGENT_PID")
"$step" ssh login "$me" "${jwk[@]}" 2>"$err"
"$step" ssh list | grep -q "$me"
[ "$(remote 2>"$err")" = signed-in ]
"$step" ssh logout "$me" 2>"$err" >/dev/null
fails "Permission denied" remote
ok "step ssh login and logout"

old=$(serial host-cert.pub)
"$step" ssh renew host-cert.pub host --force 2>"$err"
[ "$(serial host-cert.pub)" != "$old" ]
fails "" "$step" ssh renew user-cert.pub user --force
kill "$sshd_pid"
wait "$sshd_pid" 2>/dev/null || true
start_sshd
[ "$(remote "${own[@]}" user 2>"$err")" = signed-in ]
key=$(cat host)
"$step" ssh rekey host-cert.pub host --force --no-password --insecure 2>"$err"
[ "$(cat host)" != "$key" ]
ssh-keygen -L -f host-cert.pub | grep -qF "$(ssh-keygen -l -f host | cut -d' ' -f2)"
ok "step ssh renew and rekey (SSHPOP)"

"$step" ssh revoke --reasonCode 1 "${jwk[@]}" "$(serial user-cert.pub)" >/dev/null 2>"$err"
refresh
ssh-keygen -Q -f krl stranger-cert.pub >/dev/null
fails "REVOKED" ssh-keygen -Q -f krl user-cert.pub
fails "Permission denied" remote "${own[@]}" user
"$step" ssh revoke --sshpop-cert host-cert.pub --sshpop-key host "$(serial host-cert.pub)" >/dev/null 2>"$err"
fails "revoked" "$step" ssh renew host-cert.pub host --force
api GET "/cas/$id/ssh/certificates?status=revoked" | j 'd["total"] == 2'
ok "step ssh revoke (token and SSHPOP), revocation list takes effect in sshd"

# X5C: an X.509 certificate entitles its holder to SSH certificates.
"$step" ca certificate "$me" x.crt x.key "${jwk[@]}" 2>"$err"
"$step" ca roots roots.pem -f 2>"$err"
api POST "/cas/$id/provisioners" "{\"provisioner\":{\"type\":\"X5C\",\"name\":\"x5c\",\"claims\":{\"ssh\":{\"enabled\":true}},
  \"details\":{\"X5C\":{\"roots\":[\"$(base64 -w0 roots.pem)\"]}}}}" >/dev/null
"$step" ssh certificate "$me" x5c --provisioner x5c --x5c-cert x.crt --x5c-key x.key "${new[@]}" 2>"$err"
[ "$(remote "${own[@]}" x5c 2>"$err")" = signed-in ]
ok "X5C"

api PUT "/cas/$id/policy" '{"policy":{"ssh":{"user":{"allow":{"principals":["alice"]}}}}}' >/dev/null
"$step" ssh certificate alice p "${jwk[@]}" "${new[@]}" 2>"$err"
fails "CA policy" "$step" ssh certificate bob p "${jwk[@]}" "${new[@]}"
fails "CA policy" "$step" ssh certificate h.test p --host "${jwk[@]}" "${new[@]}"
ok "Policy"
echo "All checks with step CLI, ssh and sshd passed."
