# Shared parts of the tests with real clients; sourced by test-*.sh.

# Downloads a program from a GitHub release in a pinned version, verifies its checksum and prints the path.
# Renovate updates version and checksum (renovate.json), so keep both on the line of the call.
fetch() { # name repository version SHA-256 file (% = version without "v") [tar options]
  set -e # not inherited by $(…); without it, a wrong checksum would be ignored
  local dir=${XDG_CACHE_HOME:-$HOME/.cache}/ca-manager/$1-$3
  if [ ! -x "$dir/$1" ]; then
    mkdir -p "$dir"
    curl -fsSL -o "$dir/archive.tar.gz" "https://github.com/$2/releases/download/$3/${5//%/${3#v}}"
    echo "$4  $dir/archive.tar.gz" | sha256sum -c - >/dev/null
    tar -xzf "$dir/archive.tar.gz" -C "$dir" "${@:6}"
    rm "$dir/archive.tar.gz"
  fi
  echo "$dir/$1"
}
fetch_step() {
  fetch step smallstep/cli v0.31.1 fe911028db61243b170c3cedc0f60c1a3542437b78b3ba37372a176080e7aaa9 \
    step_linux_amd64.tar.gz --strip-components=2 --wildcards '*/bin/step'
}

work=$(mktemp -d)
err=$work/stderr # output of the last client call
pids=()
cleanup() {
  code=$?
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
  if [ $code -ne 0 ]; then
    for f in "$err" "$work"/*.log; do echo "--- ${f##*/}"; tail -n 40 "$f" || true; done
  fi
  rm -rf "$work"
  exit $code
}
trap cleanup EXIT

# Starts ca-manager with empty data and signs in.
start_manager() { # path port range
  port=${PORT:-18090}
  local password
  password="test-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
  CA_MANAGER_BOOTSTRAP_ADMIN_USER=admin CA_MANAGER_BOOTSTRAP_ADMIN_PASSWORD=$password \
    "$1" serve --addr "127.0.0.1:$port" --data-dir "$work/data" --ca-ports "$2" \
    >"$work/manager.log" 2>&1 &
  pids+=($!)
  until_ok curl -fs "http://127.0.0.1:$port/api/health"
  api POST /auth/login "{\"username\":\"admin\",\"password\":\"$password\"}" >/dev/null
}
api() { # method path [JSON]
  curl -fsS -X "$1" -b "$work/cookies" -c "$work/cookies" -H "X-Requested-With: ca-manager" \
    -H "Content-Type: application/json" "http://127.0.0.1:$port/api$2" ${3:+--data "$3"}
}
# Repeats a command until it succeeds (about 20 s at most).
until_ok() {
  for _ in $(seq 100); do
    if "$@" >/dev/null 2>&1; then return; fi
    sleep 0.2
  done
  echo "ERROR: gave up waiting for: $*"
  return 1
}
# Evaluates a Python expression on the JSON from stdin (named d).
j() { python3 -c 'import json, sys
r = eval(sys.argv[1], {"d": json.load(sys.stdin)})
if r is False: sys.exit("not satisfied: " + sys.argv[1])
if r is not True: sys.stdout.write(str(r))' "$1"; }
ok() { echo "ok   $1"; }
# Expected failure: the message must contain the text.
fails() { # text command…
  local want=$1
  shift
  if out=$("$@" 2>&1); then echo "ERROR: should have failed: $*"; exit 1; fi
  if ! grep -q "$want" <<<"$out"; then echo "ERROR: different message: $out"; exit 1; fi
}
