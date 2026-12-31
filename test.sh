#!/usr/bin/env bash
#
# test.sh - tests for crypt-check.sh. Uses throwaway keys and localhost only.
# Usage: ./test.sh            Exit status: 0 all passed, 1 something failed.
#
# Needs openssl, ssh-keygen and perl. Tests that need gpg, cryptsetup, sshd, openvpn,
# python3, zip or shellcheck are skipped if those are missing. Never needs root.

set -u
export LC_ALL=C NO_COLOR=1
PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin     # sshd, openvpn, cryptsetup

SCRIPT=$(cd "$(dirname "$0")" && pwd)/crypt-check.sh
LIMIT=60            # seconds before a hanging scan is killed
SCANS=''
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

# guarded CMD... - run without a terminal, with a stdin that never ends, so that anything
# asking for a password hangs, and kill the whole process group after LIMIT seconds.
mkfifo never && exec 5<>never
cat >guard.pl <<'PL'
use POSIX ();
my $limit = shift; my $pid = fork;
if (!$pid) { POSIX::setsid(); exec @ARGV; POSIX::_exit(127) }
$SIG{ALRM} = sub { kill "KILL", -$pid; exit 142 };
$SIG{INT} = $SIG{TERM} = sub { kill "TERM", -$pid };   # let the script clean up
alarm $limit;
1 while waitpid($pid, 0) == -1 && $!{EINTR};
exit($? & 127 ? 128 + ($? & 127) : $? >> 8);
PL
guarded() { perl "$T/guard.pl" "$LIMIT" "$@" <&5; }

# scan NAME ARGS... - run crypt-check.sh in the background, keep output and status
scan() {
  local name=$1; shift
  ( guarded "$BASH" "$SCRIPT" "$@" >"$name.out" 2>&1
    echo $? >"$name.status" ) &
  SCANS="$SCANS $!"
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
  ssh-keygen -q -t ecdsa -b 384 -N secret -f id_locked
  openssl pkcs12 -export -inkey rsa.key -in rsa.pem -passout pass:x -out modern.p12
  openssl pkcs12 -export -inkey rsa.key -in rsa.pem -passout pass: -out nopass.p12
  openssl pkcs8 -topk8 -v2 aes-256-cbc -in rsa.key -outform DER -passout pass:x -out encrypted.der
  openssl pkey -in rsa.key -outform DER -out key.der
  openssl pkey -in rsa.key -pubout -out public.pem
  openssl req -new -key rsa.key -subj /CN=request -out request.pem
  openssl req -in request.pem -outform DER -out request.der
  openssl x509 -req -in request.pem -CA rsa.pem -CAkey rsa.key -set_serial 2 -sha1 -out sha1.pem
  openssl genpkey -genparam -algorithm DSA -pkeyopt dsa_paramgen_bits:1024 -out dsa.param
  openssl genpkey -paramfile dsa.param -out dsa.key
  : >index; printf '[ca]\ndefault_ca=d\n[d]\ndatabase=index\ndefault_md=sha256\ndefault_crl_days=9\n' >ca.conf
  openssl ca -gencrl -config ca.conf -cert rsa.pem -keyfile rsa.key -out list.crl
} 2>setup.log
for f in rsa.pem small.pem p256.key encrypted.key rsa.der id_ed25519 id_rsa id_locked modern.p12 \
         nopass.p12 encrypted.der key.der public.pem request.pem request.der sha1.pem dsa.key list.crl; do
  [ -s "$f" ] || { echo "could not create $f:" >&2; cat setup.log >&2; exit 1; }
done

echo 'just some text' >plain.txt
printf 'STATUS_IGNORED|NOTHING|-|\nSAFE|RSA-2048|-|local policy\n' >dict.txt
printf '[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\nPresharedKey = z\n' >psk.conf
printf '[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\n' >nopsk.conf
printf 'client\nca rsa.pem\ncipher BF-CBC\nauth SHA1\n' >weak.ovpn
printf 'client\nca self.ovpn\n' >self.ovpn
printf 'client\nkey id_ed25519\n' >noremote.ovpn
cat id_ed25519.pub id_locked.pub id_ed25519.pub >authorized_keys
sed 's/$/\r/' psk.conf >crlf.conf
sed 's/$/\r/' rsa.pem >crlf.pem
printf 'age-encryption.org/v1\n-> X25519 abc\nxyz\n--- mac\n\001' >x25519.age
printf 'age-encryption.org/v1\n-> scrypt abc 18\nxyz\n--- mac\n\001' >scrypt.age
pdf() { printf '%%PDF-1.7\n5 0 obj\n<< /Filter /Standard %s >>\nendobj\ntrailer << /Encrypt 5 0 R >>\n' "$1"; }
pdf '/V 2 /R 3 /Length 128' >rc4.pdf
pdf '/V 5 /R 6 /Length 256 /CF << /StdCF << /CFM /AESV3 >> >>' >aes.pdf
printf '%%PDF-1.7\ntrailer << >>\n' >plain.pdf
mkdir -p tree/.git "tree/with space" && cp rsa.pem "tree/with space/" && cp small.pem tree/.git/ && cp plain.txt tree/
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
( cd dash && guarded "$BASH" "$SCRIPT" file -delete ) >dash.out 2>&1 &
SCANS="$SCANS $!"

scan help                --help
scan bad-option          --frobnicate
scan bad-timeout         --timeout 0 list
scan bad-dictionary      --dict does-not-exist list
scan no-target           file
scan pkcs12              file modern.p12
scan pkcs12-no-password  file nopass.p12
scan encrypted-key-der   file encrypted.der
scan key-der             file key.der
scan public-key          file public.pem
scan request             file request.pem
scan request-der         file request.der
scan sha1-signature      file sha1.pem
scan dsa-key             file dsa.key
scan crl                 file list.crl
scan crlf-cert           file crlf.pem
scan ssh-key-encrypted   file id_locked
scan authorized-keys     file authorized_keys
scan wireguard-crlf      wireguard crlf.conf
scan age-x25519          file x25519.age
scan age-passphrase      file scrypt.age
scan pdf-rc4             file rc4.pdf
scan pdf-aes             file aes.pdf
scan pdf-not-encrypted   file plain.pdf
scan directory           file tree
scan several-files       file rsa.pem small.pem
scan https-closed        https 127.0.0.1:1
scan ssh-closed          ssh 127.0.0.1:1
# Hybrid post-quantum keys need OpenSSH 10.6+, so a stand-in prints what its ssh-keygen -l does.
mkdir stub
cat >stub/ssh-keygen <<'SH'
#!/bin/sh
echo '512 SHA256:x a (MLDSA44-ED25519)'
echo '512 SHA256:x b (MLDSA87-P384)'
echo '512 SHA256:x c (MLDSA87-P384-CERT)'
SH
chmod +x stub/ssh-keygen
echo 'ssh-mldsa87-p384 AAAA' >mldsa.pub
PATH=$T/stub:$PATH scan ssh-key-mldsa file mldsa.pub
scan openvpn-closed      openvpn 127.0.0.1:1
scan wireguard-closed    wireguard 127.0.0.1:1

# Newer algorithms, if this openssl has them
if openssl genpkey -algorithm ML-DSA-65 -out mldsa.key 2>/dev/null; then scan ml-dsa-key file mldsa.key; fi

if have gpg; then
  mkdir -m 700 gnupg
  pgp() { gpg --homedir "$T/gnupg" --batch -q --trust-model always --pinentry-mode loopback --passphrase x "$@"; }
  { pgp --quick-gen-key pgp-test rsa2048 default never
    pgp --quick-add-key "$(pgp --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')" rsa2048 encr never
    pgp --armor --export -o pgp-key.asc pgp-test
    pgp -r pgp-test -e -o pgp-message.gpg plain.txt
    pgp --cipher-algo AES256 -c -o pgp-passphrase.gpg plain.txt
    pgp --digest-algo SHA512 --clearsign -o pgp-signed.asc plain.txt
    gpgconf --homedir "$T/gnupg" --kill all; } >gpg.log 2>&1
  for name in key.asc message.gpg passphrase.gpg signed.asc; do scan "pgp-${name%.*}" file "pgp-$name"; done
fi

if have cryptsetup; then
  luks() { truncate -s 20M "$1" && printf x | cryptsetup luksFormat -q --pbkdf-force-iterations "$2" --type "$3" --pbkdf "$4" "$1" -; }
  { luks luks1.img 1000 luks1 pbkdf2; luks luks2.img 4 luks2 argon2id; } >luks.log 2>&1
  scan luks1 file luks1.img
  scan luks2 file luks2.img
fi

if have zip; then
  zip -q -P secret secret.zip plain.txt
  scan zipcrypto file secret.zip
fi

port=$((20000 + RANDOM % 10000))
openssl s_server -accept "$port" -cert rsa.pem -key rsa.key -www >tls.log 2>&1 &
SERVERS=$!
wait_for tls.log ACCEPT && scan https https "localhost:$port"

# The sshd and OpenVPN servers listen on IPv4 only, while "localhost" is often IPv6 first.
if have sshd; then
  port=$((port + 1))
  printf '%s\n' "Port $port" 'ListenAddress 127.0.0.1' "HostKey $T/id_ed25519" "HostKey $T/id_rsa" \
    'PidFile none' 'KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1' \
    'Ciphers aes256-ctr,aes128-cbc' 'MACs hmac-sha2-256,hmac-sha1' >sshd.conf
  "$(command -v sshd)" -D -e -f "$T/sshd.conf" >sshd.log 2>&1 &
  SERVERS="$SERVERS $!"
  wait_for sshd.log 'Server listening' && scan ssh ssh "localhost:$port"
fi

# A whole OpenVPN scan takes almost a minute, so stop once the TLS versions are known.
OVPN_MODES='plain:udp auth:udp crypt:udp crypt-v2:udp plain:tcp'
if have openvpn; then
  { openvpn --genkey secret ta.key
    openvpn --genkey tls-crypt-v2-server v2-server.key
    openvpn --tls-crypt-v2 v2-server.key --genkey tls-crypt-v2-client v2-client.key; } >genkey.log 2>&1
  for mode in $OVPN_MODES; do
    port=$((port + 1)) name=openvpn-${mode%:*}-${mode#*:} proto=${mode#*:} server='' client=''
    case $mode in
      auth:*)     server='tls-auth ta.key 0' client='tls-auth ta.key 1' ;;
      crypt:*)    server='tls-crypt ta.key' client=$server ;;
      crypt-v2:*) server='tls-crypt-v2 v2-server.key' client='tls-crypt-v2 v2-client.key' ;;
    esac
    [ "$proto" = tcp ] && proto=tcp-server
    printf '%s\n' 'dev null' 'mode server' tls-server 'ca rsa.pem' 'cert rsa.pem' 'key rsa.key' 'dh none' \
      'local 127.0.0.1' "port $port" "proto $proto" "$server" >"$name.conf"
    printf '%s\n' client "remote localhost $port ${mode#*:}" "$client" >"$name.ovpn"
    openvpn --config "$name.conf" >"$name.log" 2>&1 &
    SERVERS="$SERVERS $!"
    wait_for "$name.log" 'Initialization Sequence Completed' || continue
    ( perl guard.pl "$LIMIT" "$BASH" "$SCRIPT" openvpn "$name.ovpn" >"$name.out" 2>&1 <&5 & pid=$!
      for _ in $(seq 300); do
        kill -0 $pid 2>/dev/null || break
        grep -q 'offered everything' "$name.out" && break
        sleep 0.1
      done
      kill $pid 2>/dev/null; wait $pid 2>/dev/null; echo stopped >"$name.status" ) &
    SCANS="$SCANS $!"
  done
fi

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

expect help              0 '^Usage:'
expect bad-option        2 'unknown option: --frobnicate'
expect bad-timeout       2 'timeout needs a number'
expect bad-dictionary    2 'dict needs a readable file'
expect no-target         2 'no target given'
expect pkcs12            0 'PKCS#12 container' '(aes|AES)-256-(cbc|CBC) +encryption|3DES|RC2' 'PKCS#12 MAC'
expect pkcs12-no-password 0 'PKCS#12 container' 'PKCS#12 MAC'
expect encrypted-key-der 0 'aes-256-cbc +encryption' 'PBKDF2'
expect key-der           0 'INTERIM +RSA-2048 +key'
expect public-key        0 'INTERIM +RSA-2048 +public key'
expect request           0 'request: .*request' 'RSA-2048 +request key' 'SHA256 +request signature'
expect request-der       0 'RSA-2048 +request key'
expect sha1-signature    1 'OBSOLETE +SHA1 +certificate signature hash'
expect dsa-key           1 'DEPRECATED +DSA-1024 +private key'
expect crl               0 'SAFE +SHA256 +CRL signature hash'
expect crlf-cert         0 'RSA-2048 +certificate key'
expect ssh-key-encrypted 0 'P-384 +SSH private key' 'SAFE +AES-256-ctr +encryption' 'bcrypt' '!without a passphrase'
expect authorized-keys   1 'ED25519 +SSH public key \(x2\)' 'P-384 +SSH public key'
expect wireguard-crlf    1 'all 1 peer'
expect age-x25519        1 'DEPRECATED +X25519 +age recipient'
expect age-passphrase    0 'SAFE +scrypt +age passphrase'
expect pdf-rc4           1 'OBSOLETE +RC4-128 +PDF'
expect pdf-aes           0 'SAFE +AES-256 +PDF'
expect pdf-not-encrypted 0 'no cryptographic format recognised'
expect directory         0 'with space/rsa.pem' '2 file\(s\) scanned, 1 with nothing' '!RSA-SMALL'
expect several-files     1 '1 interim, 0 deprecated, 1 obsolete'
expect https-closed      2 'cannot reach 127.0.0.1:1'
expect ssh-closed        2 'cannot reach 127.0.0.1:1'
expect ssh-key-mldsa     0 'SAFE +ML-DSA-44 +SSH public key' 'SAFE +ML-DSA-87 +SSH public key' '!ML-DSA-(384|25519| )'
expect openvpn-closed    2 'no OpenVPN answer'
expect wireguard-closed  2 'closed or the name does not resolve'

if [ -e ml-dsa-key.status ]; then expect ml-dsa-key 0 'SAFE +ML-DSA-65 +private key'
else skip ml-dsa-key 'ML-DSA in this openssl'; fi

if have gpg; then
  expect pgp-key        0 'RSA-2048 +PGP key' 'PGP signature hash'
  expect pgp-message    0 'RSA-2048 +PGP key' '!no readable packets' '!NO-MDC'
  expect pgp-passphrase 0 'SAFE +AES-256 +PGP encryption' 'passphrase hash'
  expect pgp-signed     0 'SHA512 +PGP signature hash' '!no readable packets'
else skip pgp gpg; fi

if have cryptsetup; then
  expect luks1 0 'SAFE +AES-256-xts-plain64 +LUKS1' 'HMAC-SHA256 +LUKS1'
  expect luks2 0 'SAFE +AES-256-xts-plain64 +LUKS2' 'argon2id +LUKS2'
else skip luks cryptsetup; fi

if ! have sshd; then skip ssh sshd
elif [ -e ssh.status ]; then
  expect ssh 1 'SAFE +SSHv2' 'DEPRECATED +curve25519-sha256 +SSH key exchange' \
    'DEPRECATED +diffie-hellman-group14-sha1' 'SAFE +aes256-ctr +SSH cipher' 'INTERIM +aes128-cbc' \
    'DEPRECATED +hmac-sha1 +SSH MAC' 'RSA-3072 +SSH host key' 'ED25519 +SSH host key' '!INCOMPLETE' '!Terrapin'
else fail ssh "the test server did not start"; cat sshd.log; fi

if have openvpn; then
  for mode in $OVPN_MODES; do
    name=openvpn-${mode%:*}-${mode#*:}
    if [ ! -e "$name.status" ]; then fail "$name" "the test server did not start"; cat "$name.log"; continue; fi
    re='control channel key from the profile accepted'
    case $mode in plain:*) re='the server answers anyone' ;; esac
    expect "$name" stopped "$re" 'TLSv1.3 +protocol' 'TLSv1.2 +protocol' "server's choice"
  done
else skip openvpn openvpn; fi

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
