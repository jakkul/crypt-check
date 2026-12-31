#!/usr/bin/env bash
#
# test.sh - tests for crypt-check.sh. Uses throwaway keys and localhost only.
# Usage: ./test.sh            Exit status: 0 all passed, 1 something failed.
#
# Needs openssl, ssh-keygen and perl. Tests that need python3, zip or shellcheck
# are skipped if those are missing.

set -u
export LC_ALL=C NO_COLOR=1

SCRIPT=$(cd "$(dirname "$0")" && pwd)/crypt-check.sh
LIMIT=60            # seconds before a hanging scan is killed
PASSED=0 FAILED=0 SKIPPED=0
SERVERS=''

T=$(mktemp -d "${TMPDIR:-/tmp}/crypt-test.XXXXXX") || exit 1
# shellcheck disable=SC2086  # a list of process ids
trap '[ -n "$SERVERS" ] && kill $SERVERS 2>/dev/null; rm -rf "$T"' EXIT
trap 'exit 130' INT TERM
cd "$T" || exit 1

have() { command -v "$1" >/dev/null 2>&1; }
pass() { PASSED=$((PASSED+1)); printf 'ok    %s\n' "$1"; }
fail() { FAILED=$((FAILED+1)); printf 'FAIL  %s: %s\n' "$1" "$2"; }
skip() { SKIPPED=$((SKIPPED+1)); printf 'skip  %s (no %s)\n' "$1" "$2"; }

# scan NAME ARGS... - run crypt-check.sh in the background, keep output and status
scan() {
  local name=$1; shift
  ( perl -e 'alarm shift; exec @ARGV' "$LIMIT" "$BASH" "$SCRIPT" "$@" >"$name.out" 2>&1
    echo $? >"$name.status" ) &
  SCANS="${SCANS:-} $!"
}

# expect NAME STATUS REGEX... - check a finished scan; a REGEX starting with ! must not match
expect() {
  local name=$1 want=$2 got re problem=''; shift 2
  got=$(cat "$name.status")
  [ "$got" = "$want" ] || problem="exit status $got, expected $want"
  for re in "$@"; do
    case $re in
      !*) grep -qE -e "${re#!}" "$name.out" && problem="unexpected output: ${re#!}" ;;
      *)  grep -qE -e "$re" "$name.out" || problem="missing output: $re" ;;
    esac
  done
  if [ -z "$problem" ]; then pass "$name"
  else fail "$name" "$problem"; sed 's/^/      | /' "$name.out" | head -20; fi
}

wait_for() { # FILE REGEX - wait up to 5 seconds for a server to be ready
  local i
  for i in $(seq 50); do grep -q "$2" "$1" 2>/dev/null && return; sleep 0.1; done
  echo "server did not start: $1 ($i tries)" >&2; return 1
}

# --- Test data ---------------------------------------------------------------
{
  openssl req -x509 -newkey rsa:2048 -nodes -keyout rsa.key -out rsa.pem -subj /CN=test
  openssl req -x509 -newkey rsa:1024 -nodes -keyout small.key -out small.pem -subj /CN=small
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256.key
  openssl pkcs8 -topk8 -v2 aes-256-cbc -in rsa.key -passout pass:x -out encrypted.key
  openssl x509 -in rsa.pem -outform DER -out rsa.der
  ssh-keygen -q -t ed25519 -N '' -f id_ed25519
  ssh-keygen -q -t rsa -b 3072 -N '' -f id_rsa
} 2>setup.log
for f in rsa.pem small.pem p256.key encrypted.key rsa.der id_ed25519 id_rsa; do
  [ -s "$f" ] || { echo "could not create $f:" >&2; cat setup.log >&2; exit 1; }
done

echo 'just some text' >plain.txt
printf 'STATUS_IGNORED|NOTHING|-|\nSAFE|RSA-2048|-|local policy\n' >dict.txt
printf '[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\nPresharedKey = z\n' >psk.conf
printf '[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\n' >nopsk.conf
printf 'client\nca rsa.pem\ncipher BF-CBC\nauth SHA1\n' >weak.ovpn
printf 'client\nca self.ovpn\n' >self.ovpn
printf 'client\nkey id_ed25519\n' >noremote.ovpn
mkdir -p dash/-delete && cp rsa.pem dash/-delete/ && touch dash/keep

# --- Scans, all at the same time ----------------------------------------------
scan usage-no-command
scan usage-bad-command   frobnicate x
scan list                list
scan missing-file        file does-not-exist
scan plain-text          file plain.txt
scan rsa-cert            file rsa.pem
scan rsa-cert-der        file rsa.der
scan small-rsa-cert      file small.pem
scan ec-key              file p256.key
scan encrypted-key       file encrypted.key
scan ssh-key             file id_ed25519
scan quiet               --quiet file rsa.pem
scan extra-dictionary    --dict dict.txt file rsa.pem
scan wireguard-psk       wireguard psk.conf
scan wireguard-no-psk    wireguard nopsk.conf
scan weak-profile        file weak.ovpn
scan self-reference      file self.ovpn
scan profile-no-remote   openvpn noremote.ovpn
scan bad-host            https 'bad host'
( cd dash && exec perl -e 'alarm shift; exec @ARGV' "$LIMIT" "$BASH" "$SCRIPT" file -delete ) >dash.out 2>&1 &
SCANS="$SCANS $!"

if have zip; then
  zip -q -P secret secret.zip plain.txt
  scan zipcrypto file secret.zip
fi

port=$((20000 + RANDOM % 10000))
openssl s_server -accept "$port" -cert rsa.pem -key rsa.key -www >tls.log 2>&1 &
SERVERS=$!
wait_for tls.log ACCEPT && scan https https "localhost:$port"

# A hostile profile must not get a private key sent to its server.
# The control profile, with a real key, proves that the listener would notice.
if have python3; then
  cat >listen.py <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print("port", s.getsockname()[1], flush=True)
while True:
    print("got", len(s.recvfrom(65535)[0]), flush=True)
PY
  { echo '-----BEGIN OpenVPN tls-crypt-v2 client key-----'
    openssl rand 600 | openssl base64
    echo '-----END OpenVPN tls-crypt-v2 client key-----'; } >v2.key
  for name in hostile genuine; do
    python3 -I listen.py >"$name.log" 2>&1 &
    SERVERS="$SERVERS $!"
    wait_for "$name.log" port || continue
    key=id_rsa; [ "$name" = genuine ] && key=v2.key
    printf 'client\nremote 127.0.0.1 %s udp\ntls-crypt-v2 %s\n' "$(awk '/^port/{print $2}' "$name.log")" "$key" >"$name.ovpn"
    scan "$name-profile" openvpn "$name.ovpn"
  done
fi

# shellcheck disable=SC2086  # a list of process ids
wait $SCANS

# --- Results -------------------------------------------------------------------
expect usage-no-command  2 '^Usage:'
expect usage-bad-command 2 'unknown command: frobnicate'
expect list              0 '^SAFE +X25519MLKEM768'
expect missing-file      2 'cannot read it'
expect plain-text        0 'no cryptographic format recognised'
expect rsa-cert          0 'INTERIM +RSA-2048 +certificate key'
expect rsa-cert-der      0 'INTERIM +RSA-2048 +certificate key'
expect small-rsa-cert    1 'OBSOLETE +RSA-SMALL-1024'
expect ec-key            1 'DEPRECATED +P-256 +private key' 'without a passphrase'
expect encrypted-key     0 'aes-256-cbc +encryption' 'PBKDF2'
expect ssh-key           1 'DEPRECATED +ED25519 +SSH private key'
expect quiet             0 '!RSA-2048' '1 interim'
expect extra-dictionary  0 'SAFE +RSA-2048 .*local policy'
expect wireguard-psk     1 'all 1 peer' 'DEPRECATED +X25519'
expect wireguard-no-psk  1 '1 of 1 peer'
expect weak-profile      1 'OBSOLETE +BF-CBC' 'DEPRECATED +HMAC-SHA1' 'RSA-2048'
expect self-reference    0 'ca file: '
expect profile-no-remote 1 "no 'remote' line" '!operator expected'
expect bad-host          2 'bad host name'

if [ -e dash/keep ] && [ -e dash/-delete/rsa.pem ] && grep -q 'RSA-2048' dash.out; then pass dash-directory
else fail dash-directory "files deleted or not scanned"; fi

if have zip; then expect zipcrypto 1 'OBSOLETE +ZipCrypto'; else skip zipcrypto zip; fi

if [ -e https.status ]; then
  expect https 1 'TLSv1.3 +protocol' 'TLSv1.2 +protocol' 'X25519 +TLS 1.3 key exchange' \
    'TLS 1.2 cipher' 'RSA-2048 +certificate key' '!INCOMPLETE'
else fail https "the test server did not start"; fi

if have python3; then
  expect hostile-profile 2 'not an OpenVPN tls-crypt-v2 client key'
  if grep -q '^got' hostile.log; then fail hostile-profile-silent "data was sent to the server"
  else pass hostile-profile-silent; fi
  if grep -q '^got' genuine.log; then pass genuine-profile-sends
  else fail genuine-profile-sends "nothing reached the listener"; fi
else skip hostile-profile python3; fi

if have shellcheck; then
  if shellcheck -S warning "$SCRIPT" "${SCRIPT%/*}/test.sh" >lint.out; then pass shellcheck
  else fail shellcheck "warnings found"; cat lint.out; fi
else skip shellcheck shellcheck; fi

printf '\n%d passed, %d failed, %d skipped\n' "$PASSED" "$FAILED" "$SKIPPED"
[ "$FAILED" = 0 ]
