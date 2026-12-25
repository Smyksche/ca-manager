#!/usr/bin/env bash
# Tests SSH sign-in for Keycloak users end to end: Keycloak sign-in, a
# certificate via the step CLI, the setup script, SSSD and sshd.
#
# Usage: scripts/test-ssh-keycloak.sh <ca-manager Docker image>
# Needs Docker, curl, openssl and python3. Everything runs in throwaway
# containers (Keycloak, CA Manager, an Ubuntu server with systemd); about two minutes.
set -euo pipefail

image=${1:?ca-manager image is missing}
. "$(dirname "${BASH_SOURCE[0]}")/test-lib.sh"
docker() { MSYS_NO_PATHCONV=1 command docker "$@"; } # for Git Bash on Windows
tag=ca-ssh-kc-$$
port=${PORT:-18092}
err=$work/stderr
cleanup() {
  code=$?
  if [ $code -ne 0 ]; then
    tail -n 30 "$err" 2>/dev/null || true
    docker logs --tail 20 $tag-ca 2>&1 || true
    docker exec $tag-srv journalctl --no-pager -n 40 -u ssh -u sssd -u ca-ssh-sync 2>&1 || true
  fi
  docker rm -fv $tag-kc $tag-ca $tag-srv >/dev/null 2>&1 || true
  docker network rm $tag >/dev/null 2>&1 || true
  rm -rf "$work"
  exit $code
}

# ---- Container ---------------------------------------------------------------

docker build -q -t ca-ssh-kc-server - >/dev/null <<'DOCKER'
FROM ubuntu:26.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
  systemd systemd-sysv openssh-server openssh-client sudo curl jq ca-certificates >/dev/null \
 && rm -f /etc/ssh/ssh_host_* && ssh-keygen -qA
DOCKER

# Certificate for Keycloak from our own CA, trusted by CA Manager and the server.
(
  cd "$work"
  export MSYS_NO_PATHCONV=1
  new=(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes)
  openssl req -x509 "${new[@]}" -days 2 -subj "/CN=Test-CA" -keyout ca.key -out ca.crt
  openssl req "${new[@]}" -subj /CN=kc.test -keyout kc.key -out kc.csr
  printf 'subjectAltName=DNS:kc.test\nbasicConstraints=CA:FALSE\n' >ext
  openssl x509 -req -in kc.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out kc.crt
) 2>"$err"
user() { # name groups
  printf '{"username":"%s","enabled":true,"email":"%s.doe@example.com","emailVerified":true,"firstName":"%s","lastName":"Doe","groups":[%s],"credentials":[{"type":"password","value":"pw"}]}' "$1" "$1" "$1" "$2"
}
realm='{"realm":"company","enabled":true,"groups":[{"name":"ssh-users"},{"name":"server-admins"}],
 "clients":[
  {"clientId":"sssd","secret":"sssd-secret","serviceAccountsEnabled":true,"standardFlowEnabled":false},
  {"clientId":"step","secret":"step-secret","directAccessGrantsEnabled":true,"protocolMappers":[{"name":"groups",
   "protocol":"openid-connect","protocolMapper":"oidc-group-membership-mapper",
   "config":{"claim.name":"groups","full.path":"true","id.token.claim":"true"}}]},
  {"clientId":"manager","secret":"manager-secret","redirectUris":["http://ca.test:8080/*"],"protocolMappers":[{"name":"groups",
   "protocol":"openid-connect","protocolMapper":"oidc-group-membership-mapper",
   "config":{"claim.name":"groups","full.path":"true","id.token.claim":"true"}}]}],
 "users":['$(user alice '"/ssh-users","/server-admins"'),$(user bob '"/ssh-users"'),$(user xoperat '"/ssh-users"'),$(user eve '')',
  {"username":"service-account-sssd","enabled":true,"serviceAccountClientId":"sssd",
   "clientRoles":{"realm-management":["view-users","query-users","query-groups"]}}]}'

docker network create $tag >/dev/null
# Files are passed as environment variables, which also works with a remote Docker.
docker run -d --name $tag-kc --network $tag --network-alias kc.test \
  -e REALM="$realm" -e CRT="$(cat "$work/kc.crt")" -e KEY="$(cat "$work/kc.key")" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin --entrypoint bash \
  quay.io/keycloak/keycloak:26.4 -c 'mkdir -p /opt/keycloak/data/import && cd /opt/keycloak/data &&
    echo "$REALM" >import/company.json && echo "$CRT" >kc.crt && echo "$KEY" >kc.key &&
    exec /opt/keycloak/bin/kc.sh start-dev --import-realm --hostname=https://kc.test --https-port=443 \
      --https-certificate-file=/opt/keycloak/data/kc.crt --https-certificate-key-file=/opt/keycloak/data/kc.key' >/dev/null
password=test-$(openssl rand -hex 12)
docker run -d --name $tag-ca --network $tag --network-alias ca.test -p "127.0.0.1:$port:8080" \
  -e CRT="$(cat "$work/ca.crt")" -e SSL_CERT_FILE=/tmp/ca.crt \
  -e CA_MANAGER_BOOTSTRAP_ADMIN_USER=admin -e CA_MANAGER_BOOTSTRAP_ADMIN_PASSWORD="$password" \
  -e CA_MANAGER_CA_PORTS=9000-9009 -e CA_MANAGER_PUBLIC_URL=http://ca.test:8080 --entrypoint sh "$image" -c 'echo "$CRT" >/tmp/ca.crt; exec ca-manager serve' >/dev/null
docker run -d --name $tag-srv --network $tag --hostname srv --privileged --cgroupns=host \
  -e CRT="$(cat "$work/ca.crt")" ca-ssh-kc-server /sbin/init >/dev/null

srv() { docker exec -i $tag-srv bash -euo pipefail -c "$1" bash "${@:2}" 2>"$err"; }
# Keycloak starts slowly: wait up to two minutes.
keycloak_up() { srv 'curl -fsS --retry 60 --retry-delay 2 --retry-all-errors -o /dev/null https://kc.test/realms/company'; }
kc() { # method path [JSON]: Keycloak administration
  srv 'k=https://kc.test
    t=$(curl -fsS -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin \
      $k/realms/master/protocol/openid-connect/token | jq -r .access_token)
    curl -fsS -X "$1" -H "Authorization: Bearer $t" -H "Content-Type: application/json" ${3:+--data "$3"} "$k/admin/realms/company/$2"' "$@"
}
kc_user() { kc GET "users?username=$1&exact=true" | j 'd[0]["id"]'; }
kc_group() { kc GET "groups?search=$1&exact=true" | j 'd[0]["id"]'; }

until_ok srv 'echo "$CRT" >/usr/local/share/ca-certificates/test-ca.crt; update-ca-certificates'
until_ok curl -fs "http://127.0.0.1:$port/api/health"
api POST /auth/login "{\"username\":\"admin\",\"password\":\"$password\"}" >/dev/null
keycloak_up
ok "Keycloak, CA Manager and server are running"

# ---- CA and provisioner ------------------------------------------------------

ca=$(api POST /cas '{"name":"SSH","description":"","organization":"Test","country":"DE",
  "dnsNames":["ca.test"],"port":9000,"keyType":"EC-P256","rootValidityDays":3650,
  "intermediateValidityDays":1825,"defaultCertHours":24,"maxCertHours":720,"rootMode":"generate",
  "acme":false,"ssh":true,"autostart":false,"startNow":true}')
id=$(j 'd["ca"]["id"]' <<<"$ca")
api POST "/cas/$id/provisioners" '{"provisioner":{"type":"OIDC","name":"keycloak","claims":{"ssh":{"enabled":true}},
  "details":{"OIDC":{"clientId":"step","clientSecret":"step-secret","groups":["ssh-users"],
  "configurationEndpoint":"https://kc.test/realms/company/.well-known/openid-configuration",
  "usernameClaim":"preferred_username","reservedUsernames":["xoperat"]}}}}' >/dev/null

# Two local accounts with their own SSH keys, and the step CLI.
tar -C "$(dirname "$(fetch_step)")" -cf - step | docker exec -i $tag-srv tar -xf - -C /usr/local/bin
srv 'mkdir -p /root/t && cd /root/t && chmod 755 /usr/local/bin/step && ssh-keygen -qt ed25519 -N "" -f localkey
  for u in xoperat oldaccount; do
    useradd -m -s /bin/bash $u; install -d -m 700 -o $u -g $u /home/$u/.ssh
    install -m 600 -o $u -g $u localkey.pub /home/$u/.ssh/authorized_keys
  done
  step ca bootstrap --ca-url "$1" --fingerprint "$2"
  cat >login <<"LOGIN"
#!/bin/bash
# account key command…
exec ssh -n -F none -i "/root/t/$2" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$1@127.0.0.1" "${@:3}"
LOGIN
  cat >cert <<"CERT"
#!/bin/bash -e
# Signs the user in to Keycloak and gets a certificate.
t=$(curl -fsS -d grant_type=password -d client_id=step -d client_secret=step-secret -d username=$1 -d password=pw \
  -d "scope=openid email" https://kc.test/realms/company/protocol/openid-connect/token | jq -r .id_token)
step ssh certificate "$1" "/root/t/${2:-$1}" --token "$t" --no-password --insecure --no-agent --force
CERT
  chmod +x login cert' "$(j 'd["ca"]["url"]' <<<"$ca")" "$(j 'd["ca"]["rootFingerprint"]' <<<"$ca")"
login() { srv '/root/t/login "$@"' "$@"; }
cert() { srv '/root/t/cert "$@"' "$@"; }
# The message from ssh is in $err.
denied() { # account key
  if login "$1" "$2" true; then echo "ERROR: $1 got in with $2"; exit 1; fi
  grep -q "Permission denied" "$err" || { echo "ERROR: different message for $1"; exit 1; }
}
no_cert() { # user
  if cert "$1"; then echo "ERROR: $1 got a certificate"; exit 1; fi
}

cert alice
cert bob
srv '[[ $(ssh-keygen -L -f /root/t/alice-cert.pub | grep -A1 Principals:) =~ [[:space:]]alice$ ]]'
no_cert eve
no_cert xoperat
ok "step CLI: name from Keycloak, group required, local account protected"
login xoperat localkey true
login oldaccount localkey true
denied alice alice

# ---- Setup script ------------------------------------------------------------

public=http://ca.test:8080/api/public/cas/$id/ssh
key=$(curl -fsS "http://127.0.0.1:$port/api/public/cas/$id/ssh/user_ca.pub" | cut -d' ' -f1,2)
setup() { # secret [options]
  srv 's=$1; k=$2; p=$3; shift 3; cd /root/t; curl -fsSo setup.sh "$p/setup.sh"
    CA_SSH_SECRET=$s bash setup.sh --ca "$p" --ca-key "$k" --keycloak https://kc.test --realm company \
      --sudo-group server-admins --local xoperat --yes "$@" 2>&1' "$1" "$key" "$public" "${@:2}"
}
if out=$(setup wrong); then echo "ERROR: wrong secret accepted"; exit 1; fi
grep -q "Keycloak is not usable" <<<"$out" || { echo "$out"; exit 1; }
login oldaccount localkey true
ok "A wrong client secret does not change sign-in"

# Since 26.8.2, Keycloak only answers clients with the scope kc-admin-api, which older versions do not have.
scope=$(kc GET client-scopes | j 'next((s["id"] for s in d if s["name"] == "kc-admin-api"), "")')
if [ -n "$scope" ]; then
  scope=clients/$(kc GET "clients?clientId=sssd" | j 'd[0]["id"]')/default-client-scopes/$scope
  if out=$(setup sssd-secret); then echo "ERROR: missing client scope not noticed"; exit 1; fi
  grep -q kc-admin-api <<<"$out" || { echo "$out"; exit 1; }
  login oldaccount localkey true
  kc PUT "$scope"
  ok "A missing client scope is named and does not change sign-in"
fi
out=$(setup sssd-secret) || { echo "$out"; exit 1; }
grep -q "No longer reachable via SSH: .*oldaccount" <<<"$out" || { echo "$out"; exit 1; }

login xoperat localkey true
denied oldaccount localkey
[ "$(login alice alice 'id -un; pwd; sudo -n id -u' | tr '\n' ' ')" = "alice /home/alice 0 " ]
[ "$(login bob bob 'id -un; stat -c %U ~' | tr '\n' ' ')" = "bob bob " ]
if login bob bob 'sudo -n true'; then echo "ERROR: bob may use sudo"; exit 1; fi
ok "First sign-in creates account and home, sudo only for the group"

# Own keys and certificates for local accounts do not open a second way in.
login bob bob 'mkdir -m 700 ~/.ssh'
srv 'install -m 600 -o bob /root/t/localkey.pub /home/bob/.ssh/authorized_keys'
denied bob localkey
web() { # principal file: certificate from the web UI
  local pub
  pub=$(srv 'ssh-keygen -qt ed25519 -N "" -f "/root/t/$1"; cat "/root/t/$1.pub"' "$2")
  api POST "/cas/$id/ssh/certificates" "{\"type\":\"user\",\"principals\":[\"$1\"],\"publicKey\":\"$pub\"}" |
    j 'd["certificateText"]' | docker exec -i $tag-srv bash -c "cat >/root/t/$2-cert.pub"
}
web oldaccount web-alt
denied oldaccount web-alt
web eve web-eve
denied eve web-eve
web xoperat web-x
login xoperat web-x true
ok "No way around the group and the local accounts"

# ---- "My SSH access" page -----------------------------------------------------

idp=$(api POST /idps '{"type":"oidc","name":"Keycloak","secret":"manager-secret","config":{"clientId":"manager",
  "issuer":"https://kc.test/realms/company","userGroups":["ssh-users"]}}' | j 'd["idp"]["id"]')
own() { # user file: signs in like a browser and gets a certificate
  srv 'cd /root/t; m=http://ca.test:8080/api; jar=$1.jar; rm -f "$jar"
    c() { curl -fsSL -c "$jar" -b "$jar" "$@"; }
    form=$(c "$m/auth/idp/$3/start" | grep -o "action=\"[^\"]*\"" | head -n 1 | cut -d\" -f2 | sed "s/&amp;/\&/g")
    c -o /dev/null -d "username=$1" -d password=pw "$form"
    ssh-keygen -qt ed25519 -N "" -f "$2"
    jq -n --arg k "$(cat "$2.pub")" "{provisioner: \"keycloak\", publicKey: \$k}" |
      c -H "X-Requested-With: ca-manager" -H "Content-Type: application/json" -d @- "$m/me/ssh/$4/certificates" |
      jq -er .certificateText >"$2-cert.pub"' "$1" "$2" "$idp" "$id"
}
no_own() { # user
  if own "$1" "own-$1"; then echo "ERROR: $1 got a certificate from the page"; exit 1; fi
}
own alice own-alice
[ "$(login alice own-alice 'id -un')" = alice ]
no_own eve
no_own xoperat
ok "My SSH access: certificate from the browser, same rules as with the step CLI"

# ---- Changes in Keycloak -----------------------------------------------------

sync() { srv 'systemctl reset-failed ca-ssh-sync 2>/dev/null; systemctl start ca-ssh-sync'; }
srv 'systemctl is-active -q ca-ssh-sync.timer'
if [ -n "$scope" ]; then
  # What happens on servers that were set up before Keycloak was updated.
  kc DELETE "$scope"
  if sync; then echo "ERROR: missing client scope not reported"; exit 1; fi
  srv 'journalctl --no-pager -u ca-ssh-sync | grep -q kc-admin-api'
  login alice alice true
  kc PUT "$scope"
  sync
  ok "Client scope missing after an update of Keycloak: reported, known users still get in"
fi
alice=$(kc_user alice)
kc DELETE "users/$alice/groups/$(kc_group server-admins)"
sync
if login alice alice 'sudo -n true'; then echo "ERROR: alice may still use sudo"; exit 1; fi
[ "$(login alice alice 'id -un')" = alice ]
ok "Removed from the group: no more sudo"

docker stop -t 2 $tag-kc >/dev/null
if sync; then echo "ERROR: outage not reported"; exit 1; fi
login alice alice true
login bob bob true
docker start $tag-kc >/dev/null
keycloak_up
ok "Keycloak outage: known users still get in"

kc PUT "users/$(kc_user bob)" '{"enabled":false}'
sync
denied bob bob
login alice alice true
no_own bob
ok "Disabled in Keycloak: sign-in blocked despite a valid certificate"

cert alice second
serial=$(srv 'ssh-keygen -L -f /root/t/alice-cert.pub' | sed -n 's/^ *Serial: //p')
api POST "/cas/$id/ssh/certificates/$serial/revoke-person" '{"reasonCode":1,"reason":"Test"}' | j 'd["count"] == 3'
sync
denied alice alice
denied alice second
denied alice own-alice
ok "All certificates of a person revoked"

# ---- Repeat and remove -------------------------------------------------------

# A failed run leaves the existing setup alone.
if setup wrong >/dev/null; then echo "ERROR: wrong secret accepted"; exit 1; fi
sync
out=$(setup sssd-secret) || { echo "$out"; exit 1; }
cert alice new
login alice new true
srv 'bash /root/t/setup.sh --remove' >/dev/null
login oldaccount localkey true
denied alice new
ok "Run again and remove"
echo "SSH sign-in with Keycloak: all checks passed"
