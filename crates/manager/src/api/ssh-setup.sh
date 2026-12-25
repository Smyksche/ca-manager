#!/usr/bin/env bash
# Sets up an SSH server so that Keycloak users can sign in with an SSH
# certificate from CA Manager. It does not create local accounts: SSSD makes
# the users known, the home directory is created at the first sign-in.
#
# CA Manager shows the matching command in the “SSH” tab. Running it again
# applies changed settings, --remove undoes the setup.
set -euo pipefail

usage() {
  cat <<'TEXT'
Usage: sudo bash setup.sh --ca URL --ca-key KEY --keycloak URL --realm NAME [options]

  --ca URL            Address of the SSH files, …/api/public/cas/<id>/ssh
  --ca-key LINE       Public key of the user CA
  --keycloak URL      Address of Keycloak (https only)
  --realm NAME        Realm
  --client ID         Client with read access to users and groups (default: sssd)
  --group NAME        Members of this group may sign in (default: ssh-users)
  --sudo-group NAME   Members of this group may use sudo without a password (default: nobody)
  --local NAMES       Local accounts that may still sign in, separated by commas
                      (default: the account that runs sudo)
  --yes               Do not ask for confirmation
  --remove            Undo the setup

The client secret is prompted for or read from the environment variable CA_SSH_SECRET.
TEXT
}
die() { echo "ERROR: $*" >&2; exit 1; }
step() { echo "==> $*"; }

LOCAL_GROUP=ssh-local
OLD_LOCAL_GROUP=ssh-lokal # name before 1.0.0; its members keep their access
SSHD_CONF=/etc/ssh/sshd_config.d/05-ca-manager.conf
CA_KEYS=/etc/ssh/ssh_user_ca.pub
KRL=/etc/ssh/revoked_keys.krl
SSSD_CONF=/etc/sssd/sssd.conf
SUDOERS=/etc/sudoers.d/ca-manager-ssh
MARK="# Managed by CA Manager (setup.sh); changes will be overwritten."
# First line of files written by earlier versions of this script.
OLD_MARK="# Vom CA Manager eingerichtet (setup.sh); Änderungen werden überschrieben."

CA_URL='' CA_KEY='' KEYCLOAK='' REALM='' CLIENT=sssd GROUP=ssh-users SUDO_GROUP='' LOCAL='' YES='' REMOVE=''
while [ $# -gt 0 ]; do
  case $1 in
    --yes) YES=1; shift; continue ;;
    --remove) REMOVE=1; shift; continue ;;
    -h|--help) usage; exit 0 ;;
  esac
  [ $# -ge 2 ] || { usage >&2; die "Missing value for “$1”."; }
  case $1 in
    --ca) CA_URL=${2%/} ;;
    --ca-key) CA_KEY=$2 ;;
    --keycloak) KEYCLOAK=${2%/} ;;
    --realm) REALM=$2 ;;
    --client) CLIENT=$2 ;;
    --group) GROUP=$2 ;;
    --sudo-group) SUDO_GROUP=$2 ;;
    --local) LOCAL=$2 ;;
    *) usage >&2; die "Unknown option “$1”." ;;
  esac
  shift 2
done
[ "$(id -u)" = 0 ] || die "Please run with sudo."

own_sssd() {
  local first
  [ -f $SSSD_CONF ] && first=$(head -1 $SSSD_CONF) && { [ "$first" = "$MARK" ] || [ "$first" = "$OLD_MARK" ]; }
}
reload_sshd() {
  mkdir -p /run/sshd
  sshd -t || return 1
  systemctl try-reload-or-restart ssh
}

if [ -n "$REMOVE" ]; then
  step "Removing the setup"
  rm -f "$SSHD_CONF"
  reload_sshd || die "sshd reports an error in the rest of its configuration."
  systemctl disable --now ca-ssh-sync.timer 2>/dev/null || true
  rm -f /etc/systemd/system/ca-ssh-sync.{service,timer} "$SUDOERS"
  rm -rf /etc/ca-ssh /usr/local/lib/ca-ssh /var/lib/ca-ssh
  if own_sssd; then
    systemctl disable --now sssd 2>/dev/null || true
    rm -f $SSSD_CONF /var/lib/sss/db/*.ldb /var/lib/sss/mc/*
  fi
  systemctl daemon-reload
  echo "Done. Home directories, packages, $CA_KEYS and the group “$LOCAL_GROUP” are kept."
  exit 0
fi

# ---- Check the settings before anything changes -------------------------------

[ -n "$CA_URL" ] && [ -n "$CA_KEY" ] && [ -n "$KEYCLOAK" ] && [ -n "$REALM" ] ||
  { usage >&2; die "--ca, --ca-key, --keycloak and --realm are required."; }
[[ $CA_URL =~ ^https?://[^[:space:]\"\'\\]+$ ]] || die "The address given with --ca is invalid."
[[ $KEYCLOAK =~ ^https://[^[:space:]\"\'\\]+$ ]] || die "Keycloak must be reachable via https, SSSD rejects http."
name='^[A-Za-z0-9_][A-Za-z0-9_.-]*$'
for v in "$REALM" "$CLIENT" "$GROUP" ${SUDO_GROUP:+"$SUDO_GROUP"}; do
  [[ $v =~ $name ]] || die "“$v” contains characters that are not allowed here."
done
[[ $CA_KEY =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+$ ]] || die "The key given with --ca-key is invalid."
if [ -f $SSSD_CONF ] && ! own_sssd; then
  die "$SSSD_CONF already exists and was not created by this script."
fi
command -v systemctl >/dev/null && command -v apt-get >/dev/null || die "Ubuntu 26.04 or later is required."

is_local() { getent -s files passwd "$1" >/dev/null; }
if [ -z "$LOCAL" ]; then
  LOCAL=${SUDO_USER:-}
  [ -n "$LOCAL" ] && [ "$LOCAL" != root ] && is_local "$LOCAL" ||
    die "Use --local to name at least one local account for emergency access."
fi
IFS=, read -ra keep <<<"$LOCAL"
for u in "${keep[@]}"; do is_local "$u" || die "The local account “$u” does not exist."; done

step "Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
version=$(LC_ALL=C apt-cache policy sssd-idp | sed -n 's/^ *Candidate: //p')
dpkg --compare-versions "${version:-0}" ge 2.11 ||
  die "SSSD ${version:-(not found)} is too old for Keycloak, 2.11 is required (Ubuntu 26.04 or later)."
apt-get install -y -qq sssd-idp sssd-common libnss-sss libpam-sss openssh-server sudo curl jq >/dev/null

if [ -z "${CA_SSH_SECRET:-}" ]; then
  read -rsp "Client secret of “$CLIENT”: " CA_SSH_SECRET </dev/tty; echo
fi
[[ $CA_SSH_SECRET =~ ^[[:graph:]]+$ ]] || die "The client secret is missing or contains spaces."

step "Checking the connection to Keycloak"
old=$(umask); umask 077
# Until confirmed, aborting restores the previous settings.
saved=$(mktemp -d)
[ ! -d /etc/ca-ssh ] || cp -a /etc/ca-ssh/. "$saved"
trap 'rm -rf /etc/ca-ssh; [ ! -f "$saved/config" ] || cp -a "$saved" /etc/ca-ssh; rm -rf "$saved"' EXIT
mkdir -p /etc/ca-ssh
printf %s "$CA_SSH_SECRET" >/etc/ca-ssh/secret
{
  echo "$MARK"
  for v in CA_URL KEYCLOAK REALM CLIENT GROUP SUDO_GROUP KRL; do printf '%s=%q\n' $v "${!v}"; done
} >/etc/ca-ssh/config
umask "$old"
mkdir -p /usr/local/lib/ca-ssh /var/lib/ca-ssh

cat >/usr/local/lib/ca-ssh/sync <<'SYNC'
#!/usr/bin/env bash
# Syncs the server: revocation list of the CA, disabled users and groups from
# Keycloak. If something is not reachable, the last state stays in effect.
# With “check”, only the connection to Keycloak is checked.
set -uo pipefail
. /etc/ca-ssh/config
state=/var/lib/ca-ssh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
umask 022
failed=0
fail() { echo "$*" >&2; failed=1; }
get() { curl -sS --fail --max-time 20 -H "@$tmp/auth" "$KEYCLOAK/admin/realms/$REALM/$1"; }

krl() {
  curl -sS --fail --max-time 20 -o "$tmp/krl" "$CA_URL/revoked_keys.krl" || return 1
  [ "$(head -c 6 "$tmp/krl")" = SSHKRL ] || return 1
  cmp -s "$tmp/krl" "$KRL" || { cp "$tmp/krl" "$KRL.new" && mv "$KRL.new" "$KRL"; }
}

login() {
  curl -sS --fail --max-time 20 -d grant_type=client_credentials --data-urlencode "client_id=$CLIENT" \
    --data-urlencode client_secret@/etc/ca-ssh/secret \
    "$KEYCLOAK/realms/$REALM/protocol/openid-connect/token" >"$tmp/token" || return 1
  (umask 077; jq -er '"Authorization: Bearer " + .access_token' "$tmp/token" >"$tmp/auth")
}

# Since 26.8.2, Keycloak answers 401 if the client does not have this scope.
scope_hint() {
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 -H "@$tmp/auth" "$KEYCLOAK/admin/realms/$REALM/groups?max=1")
  [ "$code" != 401 ] || echo " Keycloak 26.8.2 and later require the client scope “kc-admin-api”: add it to the client “$CLIENT” as a default scope."
}

# Members of a group as JSON: name and whether the account is enabled.
members() { # group
  local id
  get "groups?search=$1&exact=true" >"$tmp/groups" || return 1
  id=$(jq -r --arg n "$1" '[.. | objects | select(.name? == $n) | .id][0] // empty' "$tmp/groups") || return 1
  if [ -z "$id" ]; then
    [ "${2:-}" != strict ] || { echo "The group “$1” does not exist in Keycloak." >&2; return 1; }
    echo '[]'
    return
  fi
  get "groups/$id/members?briefRepresentation=true&max=100000" >"$tmp/members" || return 1
  jq -c '[.[] | {u: .username, on: .enabled}] | sort' "$tmp/members"
}

# SSSD 2.12 picks up new groups but does not remove old ones. That is why its
# cache is rebuilt after a change. Anyone who already has a home directory is
# loaded again right away and can therefore still sign in if Keycloak goes
# down afterwards.
rebuild() {
  local known
  known=$(find /home -mindepth 1 -maxdepth 1 -type d -uid +199999 -printf '%u\n')
  systemctl stop sssd
  rm -f /var/lib/sss/db/*.ldb /var/lib/sss/mc/*
  systemctl reset-failed sssd 2>/dev/null
  systemctl start sssd || return 1
  local u
  for u in $known; do id "$u" >/dev/null 2>&1; done
  return 0
}

if [ "${1:-}" = check ]; then
  login || { echo "Signing in with the client “$CLIENT” failed. Are address, realm and secret correct, and does the server trust Keycloak's certificate?" >&2; exit 1; }
  for g in "$GROUP" ${SUDO_GROUP:+"$SUDO_GROUP"}; do
    members "$g" strict >/dev/null || { echo "The group “$g” is not readable. Does the client's service account have the roles view-users, query-users and query-groups?$(scope_hint)" >&2; exit 1; }
  done
  exit 0
fi

krl || fail "Could not load the revocation list."
if login && members "$GROUP" >"$tmp/state" && { [ -z "$SUDO_GROUP" ] || members "$SUDO_GROUP" >>"$tmp/state"; }; then
  if ! cmp -s "$tmp/state" "$state/members"; then
    # Block first, then refresh the groups.
    jq -r '.[] | select(.on == false) | .u' "$tmp/state" | sort -u >"$state/blocked.new" &&
      mv "$state/blocked.new" "$state/blocked"
    if rebuild; then
      cp "$tmp/state" "$state/members"
      echo "Applied changed users or groups."
    else
      fail "SSSD does not start."
    fi
  fi
else
  fail "Could not query Keycloak. Disabled users and changed groups are not applied.$(scope_hint)"
fi
exit $failed
SYNC

cat >/usr/local/lib/ca-ssh/principals <<PRINCIPALS
#!/bin/sh
# Called by sshd at every sign-in with a certificate: prints the name that must
# be in the certificate. Without output, the sign-in is rejected.
grep -qxF -- "\$1" /var/lib/ca-ssh/blocked 2>/dev/null && exit 0
# A Keycloak user of the same name must not take over a local account.
if getent -s files passwd "\$1" >/dev/null; then
  getent -s files group $LOCAL_GROUP | cut -d: -f4 | tr , '\n' | grep -qxF -- "\$1" || exit 0
fi
printf '%s\n' "\$1"
PRINCIPALS
chmod 755 /usr/local/lib/ca-ssh /usr/local/lib/ca-ssh/* /var/lib/ca-ssh
/usr/local/lib/ca-ssh/sync check || die "Keycloak is not usable. SSH sign-in has not been changed."

# ---- Confirmation ------------------------------------------------------------

# Accounts added by an earlier run are kept.
members=$(getent -s files group $LOCAL_GROUP $OLD_LOCAL_GROUP | cut -d: -f4 || true)
LOCAL=$(tr , '\n' <<<"$LOCAL,$members" | sort -u | sed '/^$/d' | paste -sd,)
losing=()
while IFS=: read -r u _ uid _ _ _ shell; do
  [ "$uid" = 0 ] || { [ "$uid" -ge 1000 ] && [ "$uid" -lt 60000 ]; } || continue
  case $shell in */nologin|*/false) continue ;; esac
  [[ ",$LOCAL," == *",$u,"* ]] || losing+=("$u")
done < <(getent -s files passwd)
echo
echo "After this, only the following may sign in via SSH:"
echo "  - members of the Keycloak group “$GROUP”, only with a certificate"
echo "  - local accounts: $LOCAL"
[ ${#losing[@]} = 0 ] || echo "No longer reachable via SSH: ${losing[*]}"
if [ -z "$YES" ]; then
  read -rp "Continue? [y/N] " answer </dev/tty
  [[ $answer =~ ^[yY] ]] || die "Canceled. SSH sign-in has not been changed."
fi

trap - EXIT
rm -rf "$saved"

# ---- SSSD --------------------------------------------------------------------

step "Setting up SSSD"
umask 077
cat >$SSSD_CONF <<CONF
$MARK
[sssd]
services = nss, pam
domains = keycloak

[domain/keycloak]
id_provider = idp
# Sign-in works only with a certificate.
auth_provider = none
access_provider = permit
idp_type = keycloak:$KEYCLOAK/admin/realms/$REALM/
idp_client_id = $CLIENT
idp_client_secret = $CA_SSH_SECRET
idp_token_endpoint = $KEYCLOAK/realms/$REALM/protocol/openid-connect/token
idp_id_scope = profile
auto_private_groups = true

[nss]
default_shell = /bin/bash
fallback_homedir = /home/%u
CONF
umask 022
pam-auth-update --enable mkhomedir
systemctl enable -q sssd
systemctl reset-failed sssd 2>/dev/null || true
systemctl restart sssd || die "SSSD does not start: journalctl -u sssd"
getent group "$GROUP" >/dev/null || die "SSSD cannot find the group “$GROUP”: journalctl -u sssd"

if [ -n "$SUDO_GROUP" ]; then
  printf '%s\n%%%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$MARK" "$SUDO_GROUP" >"$SUDOERS.new"
  visudo -cqf "$SUDOERS.new" || { rm -f "$SUDOERS.new"; die "The sudo rule is invalid."; }
  chmod 440 "$SUDOERS.new"
  mv "$SUDOERS.new" "$SUDOERS"
else
  rm -f "$SUDOERS"
fi

# ---- Sync every 5 minutes ----------------------------------------------------

step "Setting up the regular sync"
cat >/etc/systemd/system/ca-ssh-sync.service <<UNIT
$MARK
[Unit]
Description=Sync revocation list and users for SSH sign-in
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/lib/ca-ssh/sync
UNIT
cat >/etc/systemd/system/ca-ssh-sync.timer <<UNIT
$MARK
[Unit]
Description=Sync SSH sign-in every 5 minutes

[Timer]
OnBootSec=30
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
UNIT
rm -f /var/lib/ca-ssh/members
/usr/local/lib/ca-ssh/sync || die "The first sync failed. SSH sign-in has not been changed."
systemctl daemon-reload
systemctl enable -q --now ca-ssh-sync.timer

# ---- sshd, only at the very end ----------------------------------------------

step "Setting up sshd"
groupadd -f --system $LOCAL_GROUP
for u in ${LOCAL//,/ }; do ! is_local "$u" || gpasswd -a "$u" $LOCAL_GROUP >/dev/null; done
touch $CA_KEYS
grep -qF "$CA_KEY" $CA_KEYS || echo "$CA_KEY" >>$CA_KEYS
backup=''
[ ! -f $SSHD_CONF ] || backup=$(cat $SSHD_CONF)
cat >$SSHD_CONF <<CONF
$MARK
TrustedUserCAKeys $CA_KEYS
RevokedKeys $KRL
AuthorizedPrincipalsCommand /usr/local/lib/ca-ssh/principals %u
AuthorizedPrincipalsCommandUser nobody
AllowGroups $GROUP $LOCAL_GROUP

# Keycloak users only get in with a certificate, not with their own keys.
Match Group !$LOCAL_GROUP,$GROUP
    AuthorizedKeysFile none
    AuthenticationMethods publickey
CONF
undo() {
  if [ -n "$backup" ]; then echo "$backup" >$SSHD_CONF; else rm -f $SSHD_CONF; fi
  die "$1 The previous sshd configuration stays in effect."
}
mkdir -p /run/sshd
sshd -t || undo "sshd rejects the new configuration."
active=$(sshd -T)
for want in "trustedusercakeys $CA_KEYS" "revokedkeys $KRL" "authorizedprincipalscommand /usr/local/lib/ca-ssh/principals %u"; do
  grep -qixF "$want" <<<"$active" || undo "Another setting in /etc/ssh overrides “${want%% *}”."
done
reload_sshd || undo "Could not reload sshd."
if grep -qi '^allowusers ' <<<"$active"; then
  echo "NOTE: /etc/ssh contains “AllowUsers”. Keycloak users must be allowed there as well."
fi

echo
echo "Done. Keep this session open and test the sign-in in a second window."
echo "In CA Manager, add these to “Reserved usernames” of the OIDC provisioner: $LOCAL"
