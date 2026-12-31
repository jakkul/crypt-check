#!/usr/bin/env bash
#
# crypt-check.sh - report which cryptographic algorithms files, HTTPS, SSH,
# OpenVPN and WireGuard endpoints use, and rate them against a dictionary.
#
# Works with bash 3.2+ (stock macOS) and Linux. Needs openssl (or LibreSSL), od,
# awk, sed, grep. Optional: ssh-keygen and ssh-keyscan (SSH keys), gpg (PGP files), zipinfo (ZIP), wg.
# Run with --help for usage.

set -u
export LC_ALL=C

# ============================================================================
# DICTIONARY:  STATUS | PATTERN | SOURCE | NOTE
#
# First match wins. Patterns are shell globs, compared in upper case.
#   SAFE        fine to use, no planned retirement
#   INTERIM     accepted today, but has an end date or a better replacement
#   DEPRECATED  still works, migrate away now
#   OBSOLETE    broken or withdrawn, stop using
#
# Sources:
#   CISA  USG Follow-Up Joint Statement on Post Quantum Cryptography, 2026-12-30
#         https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography
#   NIST  Crypto transitions timelines, as updated 2026-12-30
#         https://csrc.nist.gov/projects/crypto-transitions
#   IETF  the RFC named in the note
#   -     general practice; this script's own judgement
# ============================================================================
dictionary() { cat <<'EOF'
# --- Post-quantum and hybrid key exchange, signatures
OBSOLETE|*KYBER*|-|pre-standard draft of ML-KEM, use X25519MLKEM768
SAFE|X25519MLKEM768|NIST|hybrid; ML-KEM protects it even though X25519 alone is deprecated
SAFE|SECP256R1MLKEM768|NIST|hybrid; ML-KEM protects it even though P-256 alone is deprecated
SAFE|SECP384R1MLKEM1024|NIST|hybrid post-quantum
SAFE|MLKEM768X25519|NIST|hybrid post-quantum
SAFE|MLKEM768NISTP256|NIST|hybrid; ML-KEM protects it even though P-256 alone is deprecated
SAFE|MLKEM1024NISTP384|NIST|hybrid post-quantum
INTERIM|SNTRUP761X25519|-|hybrid post-quantum, but not a NIST algorithm; prefer mlkem768x25519
SAFE|ML-KEM-*|NIST|FIPS 203
SAFE|ML-DSA-*|NIST|FIPS 204
SAFE|SLH-DSA-*|NIST|FIPS 205

# --- Named by the CISA statement
DEPRECATED|DSA-*|CISA|among the most vulnerable, mitigate immediately; NIST disallows signing
DEPRECATED|DH-GROUP-22|CISA|among the most vulnerable, mitigate immediately
DEPRECATED|DH-GROUP-23|CISA|among the most vulnerable, mitigate immediately
DEPRECATED|DH-GROUP-24|CISA|among the most vulnerable, mitigate immediately
DEPRECATED|DH-FIPS186-*|CISA|same kind of group as IKE 22-24; NIST disallows
DEPRECATED|BLS12-*|CISA|pairing-based, mitigate immediately
DEPRECATED|BN254|CISA|pairing-based, mitigate immediately
DEPRECATED|BN256|CISA|pairing-based, mitigate immediately
DEPRECATED|BN-*|CISA|pairing-based, mitigate immediately
DEPRECATED|BN[0-9]*|CISA|pairing-based, mitigate immediately
INTERIM|P-384|NIST|not post-quantum; deprecated from 2029, disallowed from 2033
INTERIM|P-521|NIST|not post-quantum; deprecated from 2029, disallowed from 2033
OBSOLETE|P-192|-|too small
DEPRECATED|P-224|CISA|prime-field curve other than P-384/P-521; NIST disallows after 2027
DEPRECATED|P-256|CISA|prime-field curve other than P-384/P-521; NIST disallows after 2027
DEPRECATED|ED25519*|CISA|prime-field curve other than P-384/P-521; NIST disallows after 2027
DEPRECATED|X25519|CISA|prime-field curve other than P-384/P-521; fine inside an ML-KEM hybrid
DEPRECATED|ED448|CISA|by the CISA wording; NIST itself accepts Ed448 through 2028
DEPRECATED|X448|CISA|by the CISA wording; not listed by NIST
DEPRECATED|SECP256K1|CISA|prime-field curve other than P-384/P-521
DEPRECATED|BRAINPOOL*|CISA|prime-field curve other than P-384/P-521
OBSOLETE|SECT*|-|binary-field curve, withdrawn
OBSOLETE|SECP1*|-|too small
OBSOLETE|PRIME192*|-|too small

# --- RSA and finite-field DH (sizes under 2048 are turned into *-SMALL)
OBSOLETE|RSA-SMALL-*|NIST|under 2048 bits, disallowed
INTERIM|RSA|NIST|not post-quantum; size not stated here
INTERIM|RSA-[0-9]*|NIST|not post-quantum; deprecated from 2029, disallowed from 2033
OBSOLETE|DH-SMALL-*|NIST|under 2048 bits
INTERIM|DH-[0-9]*|NIST|not post-quantum; deprecated from 2029 (assumes a safe-prime group)
INTERIM|FFDHE*|NIST|not post-quantum; deprecated from 2029
OBSOLETE|ELGAMAL*|-|PGP-era encryption, rarely maintained

# --- Symmetric ciphers
SAFE|AES-128*|NIST|
SAFE|AES-192*|NIST|
SAFE|AES-256*|NIST|
SAFE|*CHACHA20*|IETF|RFC 8439; not a NIST algorithm
INTERIM|CAMELLIA*|-|sound but little used, prefer AES or ChaCha20
INTERIM|ARIA*|-|sound but little used, prefer AES or ChaCha20
INTERIM|TWOFISH*|-|sound but little used, prefer AES or ChaCha20
OBSOLETE|3DES*|NIST|encryption disallowed; Sweet32
OBSOLETE|DES-EDE*|NIST|3DES, encryption disallowed; Sweet32
OBSOLETE|DES*|-|56-bit key
OBSOLETE|RC4*|IETF|RFC 7465
OBSOLETE|RC2*|-|broken
OBSOLETE|BF-*|-|Blowfish, 64-bit block; Sweet32
OBSOLETE|BLOWFISH*|-|64-bit block; Sweet32
OBSOLETE|CAST5*|-|64-bit block; Sweet32
OBSOLETE|IDEA*|-|64-bit block
OBSOLETE|SEED*|-|retired from TLS stacks
OBSOLETE|ZIPCRYPTO|-|known-plaintext attack recovers the key
OBSOLETE|NULL*|-|no encryption
OBSOLETE|NONE|-|no protection
INTERIM|CBC-HMAC|IETF|RFC 9325 prefers AEAD ciphers (GCM, ChaCha20-Poly1305)
OBSOLETE|NO-MDC|-|no integrity protection (EFAIL)

# --- Hashes, MACs, key derivation
OBSOLETE|MD2|-|broken
OBSOLETE|MD4|-|broken
OBSOLETE|MD5|-|collisions are practical
OBSOLETE|HMAC-MD5|-|withdrawn from modern protocols
OBSOLETE|SHA1|-|collisions are practical; NIST lists it as deprecated
DEPRECATED|HMAC-SHA1|NIST|SHA-1 is being withdrawn (disallowed from 2031)
DEPRECATED|*SHA224|NIST|disallowed from 2031
INTERIM|UMAC-64|-|short 64-bit tag, prefer umac-128 or hmac-sha2
SAFE|UMAC-128|-|
OBSOLETE|RIPEMD160|-|160-bit hash
SAFE|HMAC-SHA*|NIST|
SAFE|SHA256|NIST|
SAFE|SHA384|NIST|
SAFE|SHA512*|NIST|
SAFE|SHA3-*|NIST|
SAFE|BLAKE2*|IETF|RFC 7693; not a NIST algorithm
SAFE|ARGON2*|IETF|RFC 9106
SAFE|SCRYPT|IETF|RFC 7914
SAFE|BCRYPT|-|
SAFE|PBKDF2|NIST|strength depends on the iteration count
OBSOLETE|PEM-MD5-KDF|-|one round of MD5; rewrite with: openssl pkcs8 -topk8 -v2 aes-256-cbc

# --- Protocol versions and key-exchange modes
SAFE|TLSV1.3|IETF|RFC 8446
INTERIM|TLSV1.2|IETF|no post-quantum key exchange, needs TLS 1.3
OBSOLETE|TLSV1.1|IETF|RFC 8996
OBSOLETE|TLSV1.0|IETF|RFC 8996
OBSOLETE|SSLV3|IETF|RFC 7568
SAFE|SSHV2|IETF|RFC 4253
OBSOLETE|SSHV1|-|broken protocol
DEPRECATED|SSH-KEX-SHA1|IETF|RFC 9142
INTERIM|DH-GROUP-EXCHANGE|-|group size is chosen per connection and not visible here
DEPRECATED|RSA-KEX|IETF|no forward secrecy (RFC 9325)
OBSOLETE|ANON-KEX|-|no server authentication
OBSOLETE|EXPORT|-|deliberately weakened
OBSOLETE|OPENVPN-STATIC-KEY|-|no forward secrecy; removed from new OpenVPN releases
EOF
}

# ============================================================================
# Tables used by the TLS probe
# ============================================================================
tls12_suites() { cat <<'EOF'
c02c ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
c030 ECDHE_RSA_WITH_AES_256_GCM_SHA384
cca9 ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
cca8 ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
c02b ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
c02f ECDHE_RSA_WITH_AES_128_GCM_SHA256
ccaa DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
009f DHE_RSA_WITH_AES_256_GCM_SHA384
009e DHE_RSA_WITH_AES_128_GCM_SHA256
c024 ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
c028 ECDHE_RSA_WITH_AES_256_CBC_SHA384
c023 ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
c027 ECDHE_RSA_WITH_AES_128_CBC_SHA256
c00a ECDHE_ECDSA_WITH_AES_256_CBC_SHA
c014 ECDHE_RSA_WITH_AES_256_CBC_SHA
c009 ECDHE_ECDSA_WITH_AES_128_CBC_SHA
c013 ECDHE_RSA_WITH_AES_128_CBC_SHA
006b DHE_RSA_WITH_AES_256_CBC_SHA256
0067 DHE_RSA_WITH_AES_128_CBC_SHA256
0039 DHE_RSA_WITH_AES_256_CBC_SHA
0033 DHE_RSA_WITH_AES_128_CBC_SHA
0088 DHE_RSA_WITH_CAMELLIA_256_CBC_SHA
0045 DHE_RSA_WITH_CAMELLIA_128_CBC_SHA
0038 DHE_DSS_WITH_AES_256_CBC_SHA
0032 DHE_DSS_WITH_AES_128_CBC_SHA
009d RSA_WITH_AES_256_GCM_SHA384
009c RSA_WITH_AES_128_GCM_SHA256
003d RSA_WITH_AES_256_CBC_SHA256
003c RSA_WITH_AES_128_CBC_SHA256
0035 RSA_WITH_AES_256_CBC_SHA
002f RSA_WITH_AES_128_CBC_SHA
0084 RSA_WITH_CAMELLIA_256_CBC_SHA
0041 RSA_WITH_CAMELLIA_128_CBC_SHA
0096 RSA_WITH_SEED_CBC_SHA
0007 RSA_WITH_IDEA_CBC_SHA
c008 ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA
c012 ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
0016 DHE_RSA_WITH_3DES_EDE_CBC_SHA
000a RSA_WITH_3DES_EDE_CBC_SHA
c007 ECDHE_ECDSA_WITH_RC4_128_SHA
c011 ECDHE_RSA_WITH_RC4_128_SHA
0005 RSA_WITH_RC4_128_SHA
0004 RSA_WITH_RC4_128_MD5
0015 DHE_RSA_WITH_DES_CBC_SHA
0009 RSA_WITH_DES_CBC_SHA
0003 RSA_EXPORT_WITH_RC4_40_MD5
00a6 DH_anon_WITH_AES_128_GCM_SHA256
0034 DH_anon_WITH_AES_128_CBC_SHA
c018 ECDH_anon_WITH_AES_128_CBC_SHA
c010 ECDHE_RSA_WITH_NULL_SHA
003b RSA_WITH_NULL_SHA256
0002 RSA_WITH_NULL_SHA
0001 RSA_WITH_NULL_MD5
EOF
}
tls13_suites() { cat <<'EOF'
1302 AES_256_GCM_SHA384
1303 CHACHA20_POLY1305_SHA256
1301 AES_128_GCM_SHA256
1304 AES_128_CCM_SHA256
1305 AES_128_CCM_8_SHA256
EOF
}
tls_groups() { cat <<'EOF'
11ec X25519MLKEM768
11ed SecP384r1MLKEM1024
11eb SecP256r1MLKEM768
0202 ML-KEM-1024
0201 ML-KEM-768
0200 ML-KEM-512
6399 X25519Kyber768Draft00
0018 P-384
0019 P-521
001d X25519
0017 P-256
001e X448
0021 brainpoolP512r1tls13
0020 brainpoolP384r1tls13
001f brainpoolP256r1tls13
001c brainpoolP512r1
001b brainpoolP384r1
001a brainpoolP256r1
0016 secp256k1
0015 P-224
0013 P-192
0100 ffdhe2048
0101 ffdhe3072
0102 ffdhe4096
0103 ffdhe6144
0104 ffdhe8192
EOF
}
name_of() { "$1" | awk -v c="$2" '$1==c {print $2; f=1} END {if (!f) print "UNKNOWN-0x" c}'; }
codes_of() { "$1" | awk '{printf "%s", $1}'; }

# ============================================================================
# Helpers, rating and output
# ============================================================================
TIMEOUT=6
VERBOSE=1
DICT_EXTRA=
WORST=0          # worst rank seen
ERRORS=0
N_SAFE=0 N_INTERIM=0 N_DEPRECATED=0 N_OBSOLETE=0 N_UNKNOWN=0

WORK=$(mktemp -d "${TMPDIR:-/tmp}/crypt-check.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT
trap 'exit 130' INT TERM

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_G=$'\033[32m' C_Y=$'\033[33m' C_M=$'\033[35m' C_R=$'\033[31m' C_B=$'\033[1m' C_0=$'\033[0m'
else
  C_G='' C_Y='' C_M='' C_R='' C_B='' C_0=''
fi

have()  { command -v "$1" >/dev/null 2>&1; }
upper() { printf '%s' "$1" | tr '[:lower:]' '[:upper:]'; }
title() { printf '\n%s== %s%s\n' "$C_B" "$(clean "$1")" "$C_0"; }
info()  { printf '  %-11s %s\n' "-" "$(clean "$1")"; }
err()   { printf '  %serror:%s %s\n' "$C_R" "$C_0" "$(clean "$1")" >&2; ERRORS=$((ERRORS+1)); }
# Names can come from files or servers: never pass control characters to the terminal.
clean() { printf '%s' "$1" | tr -d '\000-\037\177'; }

load_dictionary() {
  { [ -n "$DICT_EXTRA" ] && cat "$DICT_EXTRA"; dictionary; } |
    grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' >"$WORK/dict"
}

# rate NAME -> S (status), N (note), SRC, RANK
rate() {
  local name st pat src note
  name=$(upper "$1")
  S=UNKNOWN N='not in the dictionary' SRC=-
  while IFS='|' read -r st pat src note; do
    # shellcheck disable=SC2254  # the pattern is meant to be a glob
    case $name in $pat) S=$st N=$note SRC=$src; break ;; esac
  done <"$WORK/dict"
  rank "$S"
}
rank() {
  case $1 in SAFE) RANK=0 ;; INTERIM) RANK=1 ;; UNKNOWN) RANK=2 ;; DEPRECATED) RANK=3 ;; *) RANK=4 ;; esac
}

# show STATUS NAME ROLE NOTE
show() {
  local c
  rank "$1"
  [ "$RANK" -gt "$WORST" ] && WORST=$RANK
  case $1 in
    SAFE) c=$C_G N_SAFE=$((N_SAFE+1)) ;;
    INTERIM) c=$C_Y N_INTERIM=$((N_INTERIM+1)) ;;
    DEPRECATED) c=$C_M N_DEPRECATED=$((N_DEPRECATED+1)) ;;
    OBSOLETE) c=$C_R N_OBSOLETE=$((N_OBSOLETE+1)) ;;
    *) c='' N_UNKNOWN=$((N_UNKNOWN+1)) ;;
  esac
  [ "$VERBOSE" = 0 ] && [ "$RANK" -lt 2 ] && return
  printf '  %s%-11s%s %-41s %-26s %s\n' "$c" "$1" "$C_0" "$(clean "$2")" "$(clean "$3")" "$(clean "$4")"
}

# chk NAME ROLE - look one algorithm up and print it
chk() {
  rate "$1"
  [ "$SRC" != - ] && N="${N:+$N }[$SRC]"
  show "$S" "$1" "$2" "$N"
}

# chk_suite NAME - rate a TLS suite by its weakest component
chk_suite() {
  local n=$1 parts=''
  case $n in RSA_*) parts="RSA-KEX" ;; *anon*) parts="ANON-KEX" ;; *_DSS_*) parts="DSA-CERT" ;; esac
  case $n in *EXPORT*) parts="$parts EXPORT" ;; esac
  case $n in
    *AES_256*) parts="$parts AES-256" ;; *AES_128*) parts="$parts AES-128" ;;
    *CHACHA20*) parts="$parts CHACHA20" ;; *3DES*) parts="$parts 3DES" ;;
    *_DES_*) parts="$parts DES" ;; *RC4*) parts="$parts RC4" ;; *NULL*) parts="$parts NULL" ;;
    *CAMELLIA*) parts="$parts CAMELLIA" ;; *SEED*) parts="$parts SEED" ;; *IDEA*) parts="$parts IDEA" ;;
    *) parts="$parts $n" ;;
  esac
  case $n in *_CBC_*) parts="$parts CBC-HMAC" ;; esac
  case $n in *_SHA) parts="$parts HMAC-SHA1" ;; *_MD5) parts="$parts HMAC-MD5" ;; esac
  weakest "$n" "$2" "$parts"
}
# weakest NAME ROLE PARTS - print NAME with the rating of its worst part
weakest() {
  local n=$1 p worst=SAFE wr=0 why=''
  for p in $3; do
    rate "$p"
    [ "$RANK" -gt 0 ] && why="${why:+$why, }$p"
    [ "$RANK" -gt "$wr" ] && wr=$RANK worst=$S
  done
  show "$worst" "$n" "$2" "${why:+because of: $why}"
}

sized() { # sized RSA 1024 -> RSA-SMALL-1024
  if [ "$2" -lt 2048 ]; then echo "$1-SMALL-$2"; else echo "$1-$2"; fi
}
mldsa_name() { # ssh-mldsa87-p384, MLDSA87-P384-CERT -> ML-DSA-87; ML-DSA carries a hybrid's rating
  local n=${1#*[Dd][Ss][Aa]}
  n=${n#-}; echo "ML-DSA-${n%%[!0-9]*}"
}
curve_name() {
  case $(upper "$1") in
    PRIME256V1|SECP256R1|NISTP256|P-256) echo P-256 ;;
    SECP384R1|NISTP384|P-384) echo P-384 ;;
    SECP521R1|NISTP521|P-521) echo P-521 ;;
    SECP224R1|P-224) echo P-224 ;;
    PRIME192V1|SECP192R1|P-192) echo P-192 ;;
    *) echo "$1" ;;
  esac
}
hash_name() { # sha256WithRSAEncryption, ecdsa-with-SHA256, SHA2-256 ... -> SHA256
  printf '%s' "$1" | tr '[:lower:]' '[:upper:]' | sed -e 's/SHA2-/SHA/' |
    grep -oE 'SHA3-[0-9]+|SHA-?(1|224|256|384|512)|MD[245]|RIPEMD160' | head -1 | sed 's/^SHA-/SHA/'
}

to_hex()   { od -An -v -tx1 | tr -d ' \n'; }
from_hex() { # argument -> binary on stdout
  local h
  h=$(printf '%s' "$1" | sed 's/../\\x&/g')
  # shellcheck disable=SC2059
  printf "$h"
}
rand_hex() { od -An -v -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
h2()  { printf '%04x' "$1"; }                      # 16-bit length
len() { echo $(( ${#1} / 2 )); }                   # bytes in a hex string
file_size() { wc -c <"$1" 2>/dev/null | tr -d ' ' ; }

reap() { kill "$1" 2>/dev/null; wait "$1" 2>/dev/null; return 0; }

# limited SECONDS CMD... - run with a time limit (macOS has no timeout(1))
limited() {
  local ticks=$(( $1 * 10 )) pid; shift
  "$@" & pid=$!
  while [ "$ticks" -gt 0 ] && kill -0 "$pid" 2>/dev/null; do sleep 0.1; ticks=$((ticks-1)); done
  reap "$pid"
}

# ============================================================================
# TLS: build a ClientHello by hand, read the plaintext part of the answer.
# Not relying on the local openssl for this means we can see algorithms it does
# not support (LibreSSL on macOS has no ML-KEM, new OpenSSL has no RC4).
# For TLS 1.3 the key_share is sent empty, so the server has to answer with a
# HelloRetryRequest that names the group it wants.
# ============================================================================
SIGALGS=09040905090604030503060308070808080408050806080908 # first bytes; completed below
SIGALGS=${SIGALGS}0a080b0401050106010301030302010203040205020602

ext() { printf '%s%s%s' "$1" "$(h2 "$(len "$2")")" "$2"; }

client_hello() { # VERSION(hex) SUITES(hex) GROUPS(hex) SNI -> hex TLS record
  local ver=$1 suites=$2 groups=$3 sni=$4 e='' body h legacy=$1
  [ "$ver" = 0304 ] && legacy=0303
  if [ "$ver" != 0300 ]; then
    if [ -n "$sni" ]; then
      h=$(printf '%s' "$sni" | to_hex)
      e=$(ext 0000 "$(h2 $(( $(len "$h") + 3 )))00$(h2 "$(len "$h")")$h")
    fi
    e=$e$(ext 000a "$(h2 "$(len "$groups")")$groups")
    e=${e}000b00020100
    case $ver in 0303|0304) e=$e$(ext 000d "$(h2 "$(len "$SIGALGS")")$SIGALGS") ;; esac
    if [ "$ver" = 0304 ]; then e=${e}002b0003020304003300020000
    else e=${e}00170000ff01000100; fi
    e=$(h2 "$(len "$e")")$e
  fi
  body=$legacy$(rand_hex 32)00$(h2 "$(len "$suites")")${suites}0100$e
  body=01$(printf '%06x' "$(len "$body")")$body
  [ "$legacy" = 0300 ] && h=0300 || h=0301
  printf '16%s%s%s' "$h" "$(h2 "$(len "$body")")" "$body"
}

# tls_parse HEX -> T_DONE T_VER T_SUITE T_GROUP T_DH (hex prime) T_CERTS
tls_parse() {
  local x=$1 o=0 n=${#1} type l hs='' m p q end et el
  T_DONE=0 T_VER='' T_SUITE='' T_GROUP='' T_DH='' T_CERTS=''
  while [ $((o+10)) -le "$n" ]; do
    type=${x:o:2}; l=$((16#${x:o+6:4} * 2))
    [ $((o+10+l)) -gt "$n" ] && break
    case $type in
      15) T_DONE=1; break ;;      # alert: offer refused
      16) hs=$hs${x:o+10:l} ;;
      14|17) ;;
      *) T_DONE=1; break ;;       # not TLS
    esac
    o=$((o+10+l))
  done
  o=0 n=${#hs}
  while [ $((o+8)) -le "$n" ]; do
    type=${hs:o:2}; l=$((16#${hs:o+2:6} * 2))
    [ $((o+8+l)) -gt "$n" ] && break
    m=${hs:o+8:l}; o=$((o+8+l))
    case $type in
      02) T_VER=${m:0:4}
          p=$((68 + 2 + 16#${m:68:2} * 2))
          T_SUITE=${m:p:4}; p=$((p+6))
          if [ $((p+4)) -le "$l" ]; then
            end=$((p + 4 + 16#${m:p:4} * 2)); p=$((p+4))
            while [ $((p+8)) -le "$end" ] && [ $((p+8)) -le "$l" ]; do
              et=${m:p:4}; el=$((16#${m:p+4:4} * 2))
              case $et in 002b) T_VER=${m:p+8:4} ;; 0033) T_GROUP=${m:p+8:4} ;; esac
              p=$((p+8+el))
            done
          fi
          [ "$T_VER" = 0304 ] && T_DONE=1 ;;
      0b) p=6
          while [ $((p+6)) -le "$l" ]; do
            q=$((16#${m:p:6} * 2)); T_CERTS="$T_CERTS ${m:p+6:q}"; p=$((p+6+q))
          done ;;
      0c) case $(name_of tls12_suites "$T_SUITE") in
            ECDH*) [ "${m:0:2}" = 03 ] && T_GROUP=${m:2:4} ;;
            DH*) T_DH=${m:4:$((16#${m:0:4} * 2))} ;;
          esac ;;
      0e) T_DONE=1 ;;
    esac
  done
}

# exchange HEX - send a ClientHello over the current transport, parse the answer.
# Sets X_OPEN=1 if the peer could be reached, and X_LOST=1 if no verdict came back
# (timeout), as opposed to the peer refusing the offer.
exchange() { if [ "$TRANSPORT" = tls ]; then exchange_tcp "$1"; else exchange_ovpn "$1"; fi; }

# Sockets use fd 9 and loops fd 7-8 on purpose: on macOS the DNS lookup behind
# /dev/tcp/NAME leaves a guarded descriptor on the lowest free number (usually 3),
# and bash is killed (EXC_GUARD) if it then redirects onto that number.
exchange_tcp() {
  local pid ticks=$((TIMEOUT*20)) size=0 last=0 alive
  rm -f "$WORK/open" "$WORK/resp"; : >"$WORK/resp"
  from_hex "$1" >"$WORK/req"
  ( exec 9<>"/dev/tcp/$HOST/$PORT" || exit 1
    : >"$WORK/open"
    cat "$WORK/req" >&9
    exec cat <&9 >"$WORK/resp" ) 2>/dev/null &
  pid=$!
  tls_parse ''
  while [ "$ticks" -gt 0 ]; do
    alive=1; kill -0 "$pid" 2>/dev/null || alive=0
    size=$(file_size "$WORK/resp")
    if [ "$size" != "$last" ]; then
      last=$size
      tls_parse "$(to_hex <"$WORK/resp")"
      [ "$T_DONE" = 1 ] && break
    fi
    [ "$alive" = 0 ] && break
    sleep 0.05; ticks=$((ticks-1))
  done
  reap "$pid"
  X_OPEN=0 X_LOST=0
  if [ -e "$WORK/open" ]; then X_OPEN=1; else X_LOST=1; fi
  [ "$ticks" -le 0 ] && [ "$T_DONE" = 0 ] && X_LOST=1
}

# accepted VERSION SUITES GROUPS - true if the server picked something we offered
LOST=0         # offers that never got a verdict
REACHED=0      # has this target answered before?
accepted() {
  local try
  for try in 1 2 3; do
    exchange "$(client_hello "$1" "$2" "$3" "$SNI")"
    [ "$X_LOST" = 0 ] && break
    # Do not insist on a target that has never answered
    [ "$REACHED" = 0 ] && [ "$try" = 2 ] && break
  done
  if [ "$X_LOST" = 1 ]; then LOST=$((LOST+1)); else REACHED=1; fi
  [ -n "$T_SUITE" ] && [ "$T_VER" = "$1" ] || return 1
  case $T_SUITE in ????) ;; *) return 1 ;; esac
}
del_code() { # remove 4-digit code $2 from the list $1
  printf '%s' "$1" | sed 's/..../& /g' | tr ' ' '\n' | grep -v "^$2\$" | tr -d '\n'
}

chk_dh_prime() { # hex prime
  local p=$1 bits
  while [ "${p:0:2}" = 00 ]; do p=${p:2}; done
  bits=$(( ${#p} * 4 ))
  case $(upper "${p:0:16}") in
    B10B8F96A080E01D) chk DH-GROUP-22 "DHE group" ;;
    AD107E1E9123A9D0) chk DH-GROUP-23 "DHE group" ;;
    87A8E61DB4B6663C) chk DH-GROUP-24 "DHE group" ;;
    *) chk "$(sized DH "$bits")" "DHE group" ;;
  esac
}

# probe_tls - everything about the TLS server behind $TRANSPORT/$HOST/$PORT.
# Leaves certificates seen in clear (TLS 1.2 only) in SEEN_CERTS.
probe_tls() {
  local all13 all12 allg g left v name n13=0 n12=0 pref='' dh='' ecg='' seen old='' oldname=''
  all13=$(codes_of tls13_suites); all12=$(codes_of tls12_suites); allg=$(codes_of tls_groups)
  SEEN_CERTS=''; ANSWERED=0; LOST=0; REACHED=0

  # Protocol versions
  if accepted 0304 "$all13" "$allg"; then n13=1; pref=$T_GROUP; fi
  if [ "$X_OPEN" = 0 ]; then err "cannot reach $HOST:$PORT"; return 1; fi
  if accepted 0303 "$all12" "$allg"; then n12=1; old=0303 oldname=1.2; SEEN_CERTS=$T_CERTS; fi
  [ $((n13+n12)) -gt 0 ] && ANSWERED=1
  [ $n13 = 1 ] && chk TLSv1.3 "protocol"
  [ $n12 = 1 ] && chk TLSv1.2 "protocol"
  for v in 0302:TLSv1.1 0301:TLSv1.0 0300:SSLv3; do
    [ "$TRANSPORT" = ovpn ] && [ "$v" = 0300:SSLv3 ] && continue
    if accepted "${v%%:*}" "$all12" "$allg"; then
      ANSWERED=1; chk "${v#*:}" "protocol"
      [ -z "$old" ] && old=${v%%:*} && oldname=${v#*:} && oldname=${oldname#TLSv}
      [ -z "$SEEN_CERTS" ] && SEEN_CERTS=$T_CERTS
    fi
  done
  if [ $ANSWERED = 0 ]; then err "no usable TLS answer from $HOST:$PORT"; return 1; fi

  # Key-exchange groups, one at a time
  if [ $n13 = 1 ]; then
    [ -n "$pref" ] && info "server's choice when offered everything: $(name_of tls_groups "$pref")"
    for g in $(tls_groups | awk '{print $1}'); do
      case $g in 001a|001b|001c|0013|0015|0016) continue ;; esac   # not valid in TLS 1.3
      if accepted 0304 "$all13" "$g" && [ "$T_GROUP" = "$g" ]; then
        chk "$(name_of tls_groups "$g")" "TLS 1.3 key exchange"
      fi
    done
    left=$all13
    while [ -n "$left" ] && accepted 0304 "$left" "$allg"; do
      chk_suite "$(name_of tls13_suites "$T_SUITE")" "TLS 1.3 cipher"
      seen=$left; left=$(del_code "$left" "$T_SUITE"); [ "$seen" = "$left" ] && break
    done
  fi

  # Suites of TLS 1.2, or of the newest older version if there is no 1.2:
  # keep removing what the server picks until it gives up
  if [ -n "$old" ]; then
    left=$all12
    while [ -n "$left" ] && accepted "$old" "$left" "$allg"; do
      chk_suite "$(name_of tls12_suites "$T_SUITE")" "TLS $oldname cipher"
      [ -n "$T_DH" ] && dh=$T_DH
      [ -n "$T_GROUP" ] && ecg=1
      seen=$left; left=$(del_code "$left" "$T_SUITE"); [ "$seen" = "$left" ] && break
    done
    if [ -n "$ecg" ] && [ $n13 = 0 ]; then
      name=$(tls12_suites | awk '$2 ~ /^ECDHE_/ {printf "%s", $1}')
      for g in $(tls_groups | awk '{print $1}'); do
        case $g in 0[012]0[0-4]|11*|6399|001f|0020|0021) continue ;; esac  # TLS 1.3 only
        if accepted "$old" "$name" "$g" && [ "$T_GROUP" = "$g" ]; then
          chk "$(name_of tls_groups "$g")" "TLS $oldname key exchange"
        fi
      done
    fi
    [ -n "$dh" ] && chk_dh_prime "$dh"
  fi
  [ "$LOST" -gt 0 ] && err "INCOMPLETE: $LOST offer(s) got no answer in time, so findings may be missing. Try again with a longer --timeout"
  return 0
}

# split_hostport INPUT DEFAULT_PORT -> HOST PORT
split_hostport() {
  local s=$1
  PORT=$2
  case $s in
    \[*\]:*) HOST=${s%%]*}; HOST=${HOST#[}; PORT=${s##*]:} ;;
    \[*\])   HOST=${s#[}; HOST=${HOST%]} ;;
    *:*:*)   HOST=$s ;;
    *:*)     HOST=${s%:*}; PORT=${s##*:} ;;
    *)       HOST=$s ;;
  esac
  case $HOST in ''|-*|*[!A-Za-z0-9._:%-]*) err "bad host name: $s"; return 1 ;; esac
  case $PORT in ''|*[!0-9]*) err "bad port: $s"; return 1 ;; esac
}

# use_ipv4 - if HOST is a name whose first address is IPv6, set HOST to its IPv4
# address; false if there is nothing else to try. With UDP nobody falls back for us.
use_ipv4() {
  local a
  have getent || return 1                            # not on macOS
  case $HOST in *:*) return 1 ;; esac
  case $(getent ahosts "$HOST" | head -1) in *:*) ;; *) return 1 ;; esac
  a=$(getent ahostsv4 "$HOST" | awk '{print $1; exit}')
  [ -n "$a" ] && HOST=$a
}

check_https() {
  local t=$1 hp
  t=${t#https://}; t=${t%%/*}
  title "https $t"
  split_hostport "$t" 443 || return
  TRANSPORT=tls SNI=$HOST
  case $HOST in *:*|*[!0-9.]*) ;; *) SNI='' ;; esac     # IPv4 address
  case $HOST in *:*) SNI='' ;; esac                     # IPv6 address
  probe_tls || return
  hp=$HOST:$PORT; case $HOST in *:*) hp="[$HOST]:$PORT" ;; esac
  # The certificate is encrypted in TLS 1.3, so let openssl fetch it.
  if [ -n "$SNI" ]; then
    limited "$TIMEOUT" openssl s_client -connect "$hp" -servername "$SNI" -showcerts </dev/null >"$WORK/chain" 2>/dev/null
  else
    limited "$TIMEOUT" openssl s_client -connect "$hp" -showcerts </dev/null >"$WORK/chain" 2>/dev/null
  fi
  if grep -q 'BEGIN CERTIFICATE' "$WORK/chain"; then check_pem "$WORK/chain"
  elif [ -n "$SEEN_CERTS" ]; then check_seen_certs
  else info "certificate not readable with this openssl ($(openssl version))"; fi
}

check_seen_certs() {
  local c
  for c in $SEEN_CERTS; do
    from_hex "$c" >"$WORK/seen.der"
    check_cert "$WORK/seen.der" DER
  done
}

# ============================================================================
# SSH: both sides announce their algorithms in clear text before key exchange,
# so one connection shows everything. No login is attempted.
# ============================================================================
# ssh_parts KIND NAME -> dictionary names of the parts of an SSH algorithm
ssh_parts() {
  local n=${2%%@*}
  case $1 in
    kex) case $n in
        mlkem*-sha*|sntrup*-sha*) echo "${n%-sha*}" ;;
        curve25519-*) echo X25519 ;; curve448-*) echo X448 ;;
        ecdh-sha2-nistp*) curve_name "${n#ecdh-sha2-}" ;;
        *group-exchange-sha1*) echo DH-GROUP-EXCHANGE SSH-KEX-SHA1 ;;
        *group-exchange-*) echo DH-GROUP-EXCHANGE ;;
        *group1-sha1*) echo DH-SMALL-1024 SSH-KEX-SHA1 ;;
        *group14-sha1*) echo DH-2048 SSH-KEX-SHA1 ;;
        *group14-*) echo DH-2048 ;; *group15-*) echo DH-3072 ;; *group16-*) echo DH-4096 ;;
        *group17-*) echo DH-6144 ;; *group18-*) echo DH-8192 ;;
        gss-nistp256-*) echo P-256 ;; gss-curve25519-*) echo X25519 ;;
        *) echo "$n" ;;
      esac ;;
    key) n=${n%-cert-v0[01]}; n=${n#sk-}
      case $n in
        ssh-rsa) echo RSA SHA1 ;; rsa-sha2-*) echo RSA ;;   # real size: ssh-keyscan
        ssh-dss) echo DSA-1024 SHA1 ;; ssh-ed25519) echo ED25519 ;; ssh-ed448) echo ED448 ;;
        ecdsa-sha2-nistp*) curve_name "${n#ecdsa-sha2-}" ;;
        ssh-mldsa*) mldsa_name "$n" ;;
        *) echo "$n" ;;
      esac ;;
    enc) case $n in
        aes[0-9]*-cbc) n=${n#aes}; echo "AES-${n%-cbc} CBC-HMAC" ;;
        aes[0-9]*) n=${n#aes}; n=${n%%-*}; echo "AES-$n" ;;
        AEAD_AES_*) n=${n#AEAD_AES_}; echo "AES-${n%%_*}" ;;
        rijndael-cbc) echo AES-256 CBC-HMAC ;; arcfour*) echo RC4 ;; cast128-*) echo CAST5 ;;
        *) echo "$n" ;;
      esac ;;
    mac) n=${n%-etm}
      case $n in
        hmac-sha1*) echo HMAC-SHA1 ;; hmac-md5*) echo HMAC-MD5 ;;
        hmac-sha2-*) echo "HMAC-SHA${n#hmac-sha2-}" ;; hmac-ripemd160) echo RIPEMD160 ;;
        AEAD_AES_*) n=${n#AEAD_AES_}; echo "AES-${n%%_*}" ;;
        *) echo "$n" ;;
      esac ;;
  esac
}

# ssh_parse - read $WORK/resp; true once a whole KEXINIT is there.
# Sets H_BANNER H_KEX H_KEY H_ENC H_MAC (space-separated names)
ssh_parse() {
  local s line p n i l field
  H_BANNER='' H_KEX='' H_KEY='' H_ENC='' H_MAC=''
  # Keep bytes apart while looking for newlines, so that matches stay aligned.
  s=$(od -An -v -tx1 <"$WORK/resp" | tr -s ' \n' ' ')
  s=" ${s# }"
  while :; do                                        # servers may send text first
    case $s in *' 0a'*) ;; *) return 1 ;; esac
    line=${s%%' 0a'*}; s=${s#*' 0a'}
    case $line in ' 53 53 48 2d'*) break ;; esac
  done
  H_BANNER=$(from_hex "$(printf '%s' "$line" | tr -d ' ')" | tr -d '\000-\037\177-\377')
  case $H_BANNER in SSH-2.0-*|SSH-1.99-*) ;; *) return 0 ;; esac
  s=$(printf '%s' "$s" | tr -d ' ')
  [ ${#s} -ge 12 ] || return 1
  n=$((16#${s:0:8} * 2 + 8))
  [ "$n" -le 80000 ] && [ "${s:10:2}" = 14 ] || return 0
  [ ${#s} -ge "$n" ] || return 1
  p=44
  for i in 1 2 3 4 5 6; do
    [ $((p+8)) -le "$n" ] || return 0
    l=$((16#${s:p:8} * 2)); p=$((p+8))
    [ $((p+l)) -le "$n" ] || return 0
    field=$(from_hex "${s:p:l}" | tr ',' ' ' | tr -cd 'A-Za-z0-9@._/+= -'); p=$((p+l))
    case $i in
      1) H_KEX=$field ;; 2) H_KEY=$field ;;
      3) H_ENC=$field ;; 4) H_ENC="$H_ENC $field" ;;   # one list per direction
      5) H_MAC=$field ;; 6) H_MAC="$H_MAC $field" ;;
    esac
  done
  return 0
}

ssh_fetch() { # one connection; true if the server's lists arrived
  local pid ticks=$((TIMEOUT*20)) size last=0 alive ok=1
  rm -f "$WORK/open"; : >"$WORK/resp"
  printf 'SSH-2.0-crypt-check\r\n' >"$WORK/req"
  ( exec 9<>"/dev/tcp/$HOST/$PORT" || exit 1
    : >"$WORK/open"
    cat "$WORK/req" >&9
    exec cat <&9 >"$WORK/resp" ) 2>/dev/null &
  pid=$!
  while [ "$ticks" -gt 0 ]; do
    alive=1; kill -0 "$pid" 2>/dev/null || alive=0
    size=$(file_size "$WORK/resp")
    if [ "$size" != "$last" ]; then
      last=$size
      if ssh_parse; then ok=0; break; fi
    fi
    [ "$alive" = 0 ] && break
    sleep 0.05; ticks=$((ticks-1))
  done
  reap "$pid"
  return $ok
}

ssh_list() { # KIND ROLE NAMES
  local n seen=' '
  for n in $3; do
    case $seen in *" $n "*) continue ;; esac
    seen="$seen$n "
    case $n in ext-info-?|kex-strict-*) continue ;; esac     # markers, not algorithms
    weakest "$n" "$2" "$(ssh_parts "$1" "$n")"
  done
}

check_ssh() {
  local t=$1 try got=1
  t=${t#ssh://}; t=${t%%/*}; t=${t##*@}
  title "ssh $t"
  split_hostport "$t" 22 || return
  for try in 1 2; do ssh_fetch && { got=0; break; }; done
  if [ ! -e "$WORK/open" ]; then err "cannot reach $HOST:$PORT"; return; fi
  if [ $got = 1 ]; then err "no complete SSH answer from $HOST:$PORT (not SSH, too slow, or refusing us)"; return; fi
  info "server: $H_BANNER"
  case $H_BANNER in SSH-1.*) chk SSHv1 "protocol" ;; esac
  case $H_BANNER in SSH-2.0-*|SSH-1.99-*) chk SSHv2 "protocol" ;; *) return ;; esac
  if [ -z "$H_KEX" ] || [ -z "$H_KEY" ] || [ -z "$H_ENC" ]; then
    err "INCOMPLETE: could not read the algorithm lists of $HOST:$PORT"; return
  fi
  ssh_list kex "SSH key exchange" "$H_KEX"
  ssh_list key "SSH host key type" "$H_KEY"
  ssh_list enc "SSH cipher" "$H_ENC"
  ssh_list mac "SSH MAC" "$H_MAC"
  case " $H_KEX " in
    *' kex-strict-s-v00@openssh.com '*) ;;
    *) case "$H_ENC $H_MAC" in *chacha20-poly1305*|*-cbc*-etm@*)
         info "no strict key exchange: open to the Terrapin attack (CVE-2023-48795), update the server" ;; esac ;;
  esac
  # The lists do not give key sizes, so fetch the host keys themselves.
  if have ssh-keyscan; then
    limited $((TIMEOUT*2)) ssh-keyscan -T "$TIMEOUT" -p "$PORT" "$HOST" >"$WORK/hostkeys" 2>/dev/null
    # ssh-keyscan tries only the first address of a name, which may be an unused IPv6 one.
    [ -s "$WORK/hostkeys" ] ||
      limited $((TIMEOUT*2)) ssh-keyscan -4 -T "$TIMEOUT" -p "$PORT" "$HOST" >"$WORK/hostkeys" 2>/dev/null
    if [ -s "$WORK/hostkeys" ]; then check_ssh_pub "$WORK/hostkeys" "SSH host key"
    else err "INCOMPLETE: ssh-keyscan got no host keys, so their sizes were not checked"; fi
  else info "ssh-keyscan not found, host key sizes not checked"; fi
}

# ============================================================================
# OpenVPN: the same ClientHello, carried in the OpenVPN control channel.
# OV_WRAP: none | auth (tls-auth) | crypt (tls-crypt) | crypt2 (tls-crypt-v2)
# ============================================================================
OV_WRAP=none OV_KEY='' OV_WKC='' OV_DIGEST=sha1 OV_DIR='' OV_CONN=''

hmac_hex() { # DIGEST KEYHEX DATAHEX
  from_hex "$3" | openssl dgst "-$1" -mac HMAC -macopt "hexkey:$2" | sed 's/.*= *//'
}
ctr_hex() { # KEYHEX IVHEX DATAHEX
  from_hex "$3" | openssl enc -aes-256-ctr -K "$1" -iv "$2" 2>/dev/null | to_hex
}
digest_len() { case $1 in md5) echo 16 ;; sha1) echo 20 ;; sha224) echo 28 ;; sha256) echo 32 ;; sha384) echo 48 ;; *) echo 64 ;; esac; }

ov_send() { # OPCODE_BYTE BODY_HEX
  local head=$1$OV_SID replay tag p dl off
  OV_SEQ=$((OV_SEQ+1))
  replay=$(printf '%08x%08x' "$OV_SEQ" "$(date +%s)")
  case $OV_WRAP in
    none) p=$head$2 ;;
    auth)
      dl=$(digest_len "$OV_DIGEST")
      off=128; [ "$OV_DIR" = 1 ] && off=384        # hex offset of our HMAC key
      tag=$(hmac_hex "$OV_DIGEST" "${OV_KEY:off:dl*2}" "$replay$head$2")
      p=$head$tag$replay$2 ;;
    crypt*)
      tag=$(hmac_hex sha256 "${OV_KEY:384:64}" "$head$replay$2")
      p=$head$replay$tag$(ctr_hex "${OV_KEY:256:64}" "${tag:0:32}" "$2")
      [ "$1" = 50 ] && p=$p$OV_WKC ;;
  esac
  [ "$OV_PROTO" = tcp ] && p=$(h2 "$(len "$p")")$p
  # One write per datagram: go through a file, not through printf.
  from_hex "$p" >"$WORK/out"
  cat "$WORK/out" >&9 2>/dev/null
}

# ov_recv TICKS -> OV_OP OV_RSID OV_PID OV_DATA; false on timeout
ov_recv() {
  local ticks=$1 pid p='' l body n off dl
  if [ "$OV_PROTO" = udp ]; then
    : >"$WORK/in"
    dd bs=65536 count=1 <&9 >"$WORK/in" 2>/dev/null & pid=$!
    while [ "$ticks" -gt 0 ] && kill -0 "$pid" 2>/dev/null; do sleep 0.05; ticks=$((ticks-1)); done
    reap "$pid"
    p=$(to_hex <"$WORK/in")
  else
    while [ "$ticks" -gt 0 ]; do
      n=$(to_hex <"$WORK/stream"); n=${n:OV_OFF}
      if [ ${#n} -ge 4 ]; then
        l=$((16#${n:0:4} * 2))
        if [ ${#n} -ge $((l+4)) ]; then p=${n:4:l}; OV_OFF=$((OV_OFF+4+l)); break; fi
      fi
      sleep 0.05; ticks=$((ticks-1))
    done
  fi
  [ ${#p} -ge 20 ] || return 1
  OV_OP=$((16#${p:0:2} >> 3)); OV_RSID=${p:2:16}
  case $OV_WRAP in
    none) body=${p:18} ;;
    auth) dl=$(digest_len "$OV_DIGEST"); body=${p:18+dl*2+16} ;;
    crypt*) body=$(ctr_hex "${OV_KEY:0:64}" "${p:34:32}" "${p:98}") ;;
  esac
  [ ${#body} -ge 2 ] || return 1
  n=$((16#${body:0:2})); off=2
  [ "$n" -gt 0 ] && off=$((2 + n*8 + 16))
  OV_PID=-1 OV_DATA=''
  if [ "$OV_OP" != 5 ]; then                         # 5 = pure ACK
    [ ${#body} -ge $((off+8)) ] || return 1
    OV_PID=$((16#${body:off:8})); OV_DATA=${body:off+8}
  fi
  return 0
}

exchange_ovpn() {
  local reader='' i tls next reset=38
  X_OPEN=0 X_LOST=1; tls_parse ''
  OV_SID=$(rand_hex 8) OV_SEQ=0 OV_OFF=0
  [ "$OV_WRAP" = crypt2 ] && reset=50
  if [ "$OV_PROTO" = tcp ]; then
    # The first time, connect in a child, so that a filtered port cannot hang us.
    [ "$OV_CONN" = "$HOST:$PORT" ] || rm -f "$WORK/open"
    [ -e "$WORK/open" ] || limited "$TIMEOUT" bash -c 'exec 9<>"/dev/tcp/$1/$2" && : >"$3"' _ "$HOST" "$PORT" "$WORK/open" 2>/dev/null
    [ -e "$WORK/open" ] || return
    OV_CONN=$HOST:$PORT
  fi
  { exec 9<>"/dev/$OV_PROTO/$HOST/$PORT"; } 2>/dev/null || return
  if [ "$OV_PROTO" = tcp ]; then
    : >"$WORK/stream"; cat <&9 >"$WORK/stream" 2>/dev/null & reader=$!
  fi
  for _ in 1 2; do
    ov_send "$reset" 0000000000
    if ov_recv 40 && [ "$OV_OP" = 8 ]; then X_OPEN=1; break; fi
    [ "$OV_PROTO" = tcp ] && break
  done
  if [ $X_OPEN = 1 ]; then
    X_LOST=0
    OV_PEER=$OV_RSID
    ov_send 20 "0100000000${OV_PEER}00000001$1"
    local pkt; pkt=()
    # A refused hello usually gets no answer at all, only an ACK or silence.
    while ov_recv 40; do
      [ "$OV_PID" -ge 0 ] || continue
      ov_send 28 "01$(printf '%08x' "$OV_PID")$OV_PEER"
      [ "$OV_OP" = 4 ] || continue
      pkt[$OV_PID]=$OV_DATA
      tls='' next=1
      while [ -n "${pkt[$next]:-}" ]; do tls=$tls${pkt[$next]}; next=$((next+1)); done
      tls_parse "$tls"
      [ "$T_DONE" = 1 ] && break
    done
  fi
  [ -n "$reader" ] && reap "$reader"
  exec 9>&-
}

# Value of a directive in an OpenVPN config
ov_opt() { awk -v k="$1" '/^[[:space:]]*</{inb=!/<\//} !inb && $1==k {$1=""; sub(/^ +/,""); sub(/\r$/,""); print; exit}' "$2"; }
ov_inline() { awk -v k="$1" '{sub(/\r$/,"")} $0=="</" k ">"{exit} p{print} $0=="<" k ">"{p=1}' "$2"; }
ov_path() { # path relative to the profile
  local p=${1%\"}; p=${p#\"}
  case $p in /*) printf '%s' "$p" ;; *) printf '%s/%s' "$(dirname "$2")" "$p" ;; esac
}

# Read the control-channel key of a profile into OV_WRAP/OV_KEY
ov_load_key() {
  local f=$1 opt text line dir b64
  OV_WRAP=none OV_KEY='' OV_WKC='' OV_DIR=$(ov_opt key-direction "$f")
  OV_DIGEST=$(ov_opt auth "$f" | tr '[:upper:]' '[:lower:]' | tr -d '-'); OV_DIGEST=${OV_DIGEST:-sha1}
  for opt in tls-crypt-v2 tls-crypt tls-auth; do
    text=$(ov_inline "$opt" "$f")
    if [ -z "$text" ]; then
      line=$(ov_opt "$opt" "$f"); [ -n "$line" ] || continue
      dir=$(printf '%s' "$line" | awk 'NF>1 && $NF ~ /^[01]$/ {print $NF}')
      [ -n "$dir" ] && { OV_DIR=$dir; line=${line% *}; }
      line=$(ov_path "$line" "$f")
      text=$([ -f "$line" ] && cat "$line" 2>/dev/null) || { err "cannot read $opt key: $line"; return 1; }
    fi
    if [ "$opt" = tls-crypt-v2 ]; then
      # Part of this key is sent to the server in clear. Take nothing but a real
      # tls-crypt-v2 block, or a hostile profile could name any file, such as an
      # SSH private key, and have it sent to a server of its choice.
      b64=$(printf '%s\n' "$text" | awk '{sub(/\r$/,"")}
        $0=="-----BEGIN OpenVPN tls-crypt-v2 client key-----"{on=1; next}
        /^-----/{if (on) exit} on{print}' | tr -d ' \r\n')
      [ -n "$b64" ] || { err "the tls-crypt-v2 key is not an OpenVPN tls-crypt-v2 client key, not using it"; return 1; }
      OV_KEY=$(printf '%s' "$b64" | openssl base64 -d -A | to_hex)
      OV_WKC=${OV_KEY:512}; OV_WRAP=crypt2
    else
      OV_KEY=$(printf '%s\n' "$text" | grep -E '^[0-9a-fA-F]+[[:space:]]*$' | tr -d ' \r\n')
      OV_WRAP=${opt#tls-}
    fi
    [ ${#OV_KEY} -ge 512 ] || { err "$opt key is incomplete"; return 1; }
    return 0
  done
}

ov_probe() { # HOST/PORT already set; $1 = proto
  local hello
  OV_PROTO=$1 TRANSPORT=ovpn SNI=''
  title "openvpn $HOST:$PORT/$OV_PROTO"
  hello=$(client_hello 0303 "$(codes_of tls12_suites)" "$(codes_of tls_groups)" '')
  exchange "$hello"
  if [ "$X_OPEN" = 0 ] && [ "$OV_PROTO" = udp ] && use_ipv4; then
    info "no answer over IPv6, trying $HOST"
    exchange "$hello"
  fi
  if [ "$X_OPEN" = 0 ]; then
    if [ "$OV_WRAP" = none ]; then
      err "no OpenVPN answer. Wrong port or protocol, or the server uses tls-auth/tls-crypt and stays silent: then pass the client .ovpn profile instead"
    else
      err "no OpenVPN answer, even with the tls-$OV_WRAP key from the profile"
    fi
    return
  fi
  [ "$OV_WRAP" = none ] && info "no tls-auth/tls-crypt: the server answers anyone" \
                        || info "control channel key from the profile accepted (tls-$OV_WRAP)"
  info "slow: refused offers get no reply, so each one waits for a timeout"
  probe_tls || return
  if [ -n "$SEEN_CERTS" ]; then check_seen_certs
  else info "server certificate is encrypted (TLS 1.3 only), not checked"; fi
  info "data-channel cipher is agreed after login and cannot be seen from outside"
}

check_openvpn() {
  local t=$1 proto=udp line h p pr n=0 defport defproto
  if [ -f "$t" ]; then
    title "openvpn profile $t"
    check_ovpn_config "$t"
    ov_load_key "$t" || return
    defport=$(ov_opt port "$t"); [ -n "$defport" ] || defport=$(ov_opt rport "$t")
    defproto=$(ov_opt proto "$t")
    awk '/^[[:space:]]*</{if (/<connection>|<\/connection>/) next; inb=!/<\//}
         !inb && $1=="remote" {sub(/\r$/,""); print $2, $3, $4}' "$t" | sort -u >"$WORK/remotes"
    while read -r h p pr <&8; do
      n=$((n+1))
      split_hostport "$h" "${p:-${defport:-1194}}" || continue
      case ${pr:-${defproto:-udp}} in tcp*) ov_probe tcp ;; *) ov_probe udp ;; esac
    done 8<"$WORK/remotes"
    [ $n = 0 ] && info "no 'remote' line, so no endpoint to probe"
    return
  fi
  OV_WRAP=none
  case $t in */tcp) proto=tcp; t=${t%/tcp} ;; */udp) t=${t%/udp} ;; esac
  split_hostport "$t" 1194 || { return; }
  ov_probe "$proto"
}

IN_PROFILE=0   # 1 while checking a file that a profile refers to
check_ovpn_config() {
  local f=$1 v c k
  v=$(ov_opt data-ciphers "$f"); [ -n "$v" ] || v=$(ov_opt ncp-ciphers "$f")
  for c in $(printf '%s' "$v" | tr ':' ' '); do
    case $c in DEFAULT|\?*) c=${c#\?} ;; esac
    [ "$c" = DEFAULT ] && continue
    chk "$c" "data cipher (offered)"
  done
  c=$(ov_opt cipher "$f"); [ -n "$c" ] && chk "$c" "data cipher (cipher)"
  [ -z "$v$c" ] && info "no cipher set: OpenVPN 2.5+ uses AES-GCM/ChaCha20, 2.3 and older BF-CBC"
  k=$(ov_opt auth "$f")
  [ -n "$k" ] && chk "HMAC-$(printf '%s' "$k" | tr -d '-')" "packet MAC (auth)"
  v=$(ov_opt tls-version-min "$f"); [ -n "$v" ] && chk "TLSv${v%% *}" "minimum TLS version"
  v=$(ov_opt tls-groups "$f"); [ -n "$v" ] || v=$(ov_opt ecdh-curve "$f")
  for c in $(printf '%s' "$v" | tr ':' ' '); do chk "$(curve_name "$c")" "TLS group"; done
  if [ -n "$(ov_opt secret "$f")$(ov_inline secret "$f")" ]; then chk OPENVPN-STATIC-KEY "key exchange"; fi
  if [ -n "$(ov_opt tls-crypt "$f")$(ov_inline tls-crypt "$f")$(ov_opt tls-crypt-v2 "$f")$(ov_inline tls-crypt-v2 "$f")" ]; then
    chk AES-256-CTR "tls-crypt"
  fi
  grep -q 'BEGIN [A-Z ]*\(CERTIFICATE\|PRIVATE KEY\)' "$f" && check_pem "$f"
  # Follow references one level only: a profile may refer to itself.
  [ "$IN_PROFILE" = 1 ] && return 0
  local IN_PROFILE=1
  for k in ca cert key pkcs12 dh; do
    v=$(ov_opt "$k" "$f"); [ -n "$v" ] || continue
    [ "$v" = none ] && continue
    [ "$v" = '[inline]' ] && continue
    v=$(ov_path "$v" "$f")
    if [ -f "$v" ] && [ -r "$v" ]; then info "$k file: $v"; check_content "$v"; else info "$k file not readable: $v"; fi
  done
}

# ============================================================================
# WireGuard: nothing is negotiated, every version uses the same algorithms.
# ============================================================================
wg_fixed() {
  chk X25519 "key exchange"
  chk ChaCha20-Poly1305 "data and handshake"
  chk BLAKE2s "hash"
}
wg_psk() { # PEERS PEERS_WITH_PSK
  if [ "$1" -gt 0 ] && [ "$1" = "$2" ]; then
    info "all $1 peer(s) have a PresharedKey: recorded traffic stays protected if X25519 falls"
  else
    info "$(($1-$2)) of $1 peer(s) have no PresharedKey: add one (wg genpsk) to compensate for X25519"
  fi
}
check_wg_config() {
  wg_fixed
  # Counts only; key values are never printed.
  # shellcheck disable=SC2046
  wg_psk $(awk '{l=tolower($0); gsub(/[[:space:]]/,"",l)}
    l=="[peer]"{n++} l ~ /^presharedkey=./{k++} END{print n+0, k+0}' "$1")
}
# A closed port gives an ICMP error, which makes the second write fail.
# Not with cat: the one in uutils (Ubuntu 25.10 and later) hides that error.
udp_open() { ( exec 9<>"/dev/udp/$HOST/$PORT" && env echo >&9 && sleep 1 && env echo >&9 ) 2>/dev/null; }

check_wireguard() {
  local t=$1 out
  title "wireguard $t"
  if [ -f "$t" ]; then check_wg_config "$t"; return; fi
  case $t in
    *[:.]*)
      split_hostport "$t" 51820 || return
      wg_fixed
      if udp_open || { use_ipv4 && udp_open; }; then
        info "port did not refuse us, but WireGuard never answers strangers: not confirmed to be WireGuard"
      else
        err "$HOST:$PORT/udp is closed or the name does not resolve"
      fi
      info "ratings above come from the protocol definition. Pass the .conf file to check for a PresharedKey" ;;
    *)
      have wg || { err "'$t' is not a file or host:port, and the wg tool is not installed"; return; }
      out=$(wg show "$t" preshared-keys 2>&1) || { err "wg show: $out (root needed?)"; return; }
      wg_fixed
      # shellcheck disable=SC2046
      wg_psk $(printf '%s\n' "$out" | awk 'NF{n++} NF && $2!="(none)"{k++} END{print n+0, k+0}') ;;
  esac
}

# ============================================================================
# Files
# ============================================================================
# Older LibreSSL prints newer algorithms as bare OIDs, or not at all.
oid_name() {
  case $1 in
    1.3.101.110) echo X25519 ;; 1.3.101.111) echo X448 ;;
    1.3.101.112) echo ED25519 ;; 1.3.101.113) echo ED448 ;;
    2.16.840.1.101.3.4.3.17) echo ML-DSA-44 ;; 2.16.840.1.101.3.4.3.18) echo ML-DSA-65 ;;
    2.16.840.1.101.3.4.3.19) echo ML-DSA-87 ;;
    2.16.840.1.101.3.4.4.1) echo ML-KEM-512 ;; 2.16.840.1.101.3.4.4.2) echo ML-KEM-768 ;;
    2.16.840.1.101.3.4.4.3) echo ML-KEM-1024 ;;
    *) echo "$1" ;;
  esac
}
# key_text FILE private|public - describe a PEM key, falling back to its OID
key_text() {
  local t pub=''
  [ "$2" = public ] && pub=-pubin
  # shellcheck disable=SC2086
  t=$(openssl pkey $pub -in "$1" -noout -text_pub -passin pass: 2>/dev/null)
  if [ -z "$t" ]; then
    t=$(openssl asn1parse -in "$1" 2>/dev/null | sed -n 's/.*OBJECT *://p' | head -1)
    [ -n "$t" ] && t="Public Key Algorithm: $t"
  fi
  [ -n "$t" ] && printf '%s\n' "$t"
}

# chk_pubkey TEXT ROLE - TEXT is "openssl ... -text" output
chk_pubkey() {
  local t=$1 alg bits curve
  alg=$(printf '%s\n' "$t" | sed -n 's/.*Public Key Algorithm: *//p' | head -1)
  bits=$(printf '%s\n' "$t" | sed -n 's/.*(\([0-9][0-9]*\) bit.*/\1/p' | head -1)
  curve=$(printf '%s\n' "$t" | sed -n 's/.*ASN1 OID: *//p' | head -1)
  if [ -z "$alg" ]; then       # pkey output has no algorithm line
    alg=$(printf '%s\n' "$t" | grep -oE '(ED|X)(25519|448)|ML-(DSA|KEM)-[0-9]+|SLH-DSA-[A-Za-z0-9-]+' | head -1)
    if [ -z "$alg" ]; then
      case $t in
        *"ASN1 OID"*) alg=ec ;; *[Mm]odulus*) alg=rsa ;; *DSA*|*"P:   "*) alg=dsa ;; *DH*) alg=dh ;;
      esac
    fi
  fi
  alg=$(oid_name "$alg")
  case $(upper "$alg") in
    *RSA*) chk "$(sized RSA "${bits:-0}")" "$2" ;;
    *ECPUBLICKEY*|EC) chk "$(curve_name "${curve:-EC-explicit-parameters}")" "$2" ;;
    ML-*|SLH-*|ED*|X25519|X448) chk "$alg" "$2" ;;
    *DSA*) chk "DSA-${bits:-unknown}" "$2" ;;
    DH*|*DHPUBLIC*) chk "$(sized DH "${bits:-0}")" "$2" ;;
    *) chk "${alg:-unrecognised-key}" "$2" ;;
  esac
}

check_cert() { # FILE FORMAT [req]
  local t kind=${3:-x509} role=certificate sig h subj iss
  t=$(openssl "$kind" -inform "$2" -in "$1" -noout -text 2>/dev/null) || { info "unreadable $kind"; return 1; }
  [ "$kind" = req ] && role=request
  subj=$(printf '%s\n' "$t" | sed -n 's/^ *Subject: *//p' | head -1)
  iss=$(printf '%s\n' "$t" | sed -n 's/^ *Issuer: *//p' | head -1)
  info "$role: ${subj:-(no subject)}"
  chk_pubkey "$t" "$role key"
  if [ "$kind" = x509 ] && [ "$subj" = "$iss" ]; then
    info "self-signed, so its own signature is not rated"; return 0
  fi
  sig=$(printf '%s\n' "$t" | sed -n 's/^ *Signature Algorithm: *//p' | head -1)
  h=$(hash_name "$sig")
  [ -n "$h" ] || h=$(hash_name "$(printf '%s\n' "$t" | sed -n 's/^ *Hash Algorithm: *//p' | head -1)")
  if [ -n "$h" ]; then chk "$h" "$role signature hash"; else chk "$(oid_name "$sig")" "$role signature"; fi
}

# Name the encryption used by an encrypted PKCS#8 / PKCS#12 structure
check_pbe() { # asn1parse output
  local o seen=' '
  for o in $(printf '%s\n' "$1" | sed -n 's/.*OBJECT *://p' | tr ' ' '_'); do
    case $seen in *" $o "*) continue ;; esac
    seen="$seen$o "
    case $(upper "$o") in
      PBKDF2|SCRYPT|*:SCRYPT|ID-SCRYPT) chk "${o##*:}" "key derivation" ;;
      HMACWITH*) chk "HMAC-$(hash_name "$o")" "key derivation MAC" ;;
      PBEWITH*3-KEYTRIPLEDES*|PBEWITH*2-KEYTRIPLEDES*) chk 3DES "encryption"; chk SHA1 "key derivation" ;;
      PBEWITH*RC2*) chk RC2 "encryption" ;;
      PBEWITH*RC4*) chk RC4 "encryption" ;;
      PBEWITH*DES*) chk DES "encryption" ;;
      AES-*|DES-*|CAMELLIA-*|ARIA-*|RC2-*|CHACHA20*) chk "$o" "encryption" ;;
    esac
  done
}

check_pem() { # every PEM block in the file
  local dir b label t
  dir=$(mktemp -d "$WORK/pem.XXXXXX")
  awk -v d="$dir" '{sub(/\r$/,"")}
    /^-----BEGIN /{n++; f=sprintf("%s/%05d", d, n); on=1}
    on{print >f} /^-----END /{if (on) close(f); on=0}' "$1"
  for b in "$dir"/*; do
    [ -f "$b" ] || continue
    label=$(sed -n '1s/^-----BEGIN \(.*\)-----.*/\1/p' "$b")
    case $label in
      *CERTIFICATE\ REQUEST) check_cert "$b" PEM req ;;
      CERTIFICATE|X509\ CERTIFICATE|TRUSTED\ CERTIFICATE) check_cert "$b" PEM ;;
      X509\ CRL)
        t=$(openssl crl -in "$b" -noout -text 2>/dev/null | sed -n 's/^ *Signature Algorithm: *//p' | head -1)
        t=$(hash_name "$t"); chk "${t:-unknown}" "CRL signature hash" ;;
      OPENSSH\ PRIVATE\ KEY) check_ssh_private "$b" ;;
      ENCRYPTED\ PRIVATE\ KEY)
        info "encrypted private key (key type is not visible without the passphrase)"
        check_pbe "$(openssl asn1parse -in "$b" 2>/dev/null)" ;;
      *PRIVATE\ KEY)
        t=$(sed -n 's/^DEK-Info: *\([^,]*\).*/\1/p' "$b")
        if [ -n "$t" ]; then
          info "encrypted $label"
          chk "$t" "encryption"; chk PEM-MD5-KDF "key derivation"
          case $label in DSA*) chk DSA-unknown "private key" ;; esac
        else
          if t=$(key_text "$b" private); then
            chk_pubkey "$t" "private key"
            info "private key is stored without a passphrase"
          else info "unreadable $label"; fi
        fi ;;
      *PUBLIC\ KEY)
        case $label in RSA*) t=$(openssl rsa -RSAPublicKey_in -in "$b" -noout -text 2>/dev/null) ;;
                       *) t=$(key_text "$b" public) ;; esac
        [ -n "$t" ] && chk_pubkey "$t" "public key" || info "unreadable $label" ;;
      X9.42\ DH\ PARAMETERS) chk DH-FIPS186-parameters "DH parameters" ;;
      DH\ PARAMETERS)
        t=$(openssl dhparam -in "$b" -noout -text 2>/dev/null | sed -n 's/.*(\([0-9]*\) bit.*/\1/p' | head -1)
        chk "$(sized DH "${t:-0}")" "DH parameters" ;;
      PGP\ SIGNED\ MESSAGE|EC\ PARAMETERS|OpenVPN*) ;;   # a signed text's signature is its own block
      PGP*) check_pgp "$b" ;;
      *) info "PEM block not handled: $label" ;;
    esac
  done
  rm -rf "$dir"
}

check_ssh_private() {
  local c
  check_ssh_pub "$1" "SSH private key"
  c=$(grep -v -e '-----' "$1" | tr -d '\r\n' | openssl base64 -d -A 2>/dev/null | head -c 64 | to_hex)
  # "openssh-key-v1\0", then a length-prefixed cipher name
  c=${c:30}; [ ${#c} -gt 8 ] || return
  c=$(from_hex "${c:8:$((16#${c:0:8} * 2))}")
  if [ "$c" = none ]; then info "private key is stored without a passphrase"
  else
    case $c in aes[0-9]*) c=AES-${c#aes} ;; esac
    chk "$c" "encryption"; chk bcrypt "key derivation"
  fi
}

check_ssh_pub() { # FILE ROLE; also authorized_keys and known_hosts
  local n bits type
  have ssh-keygen || { info "ssh-keygen not found, SSH keys not checked"; return; }
  chmod 600 "$WORK"/pem.*/* 2>/dev/null
  ssh-keygen -lf "$1" 2>/dev/null | awk '{t=$NF; gsub(/[()]/,"",t); print $1, t}' | sort | uniq -c >"$WORK/ssh"
  [ -s "$WORK/ssh" ] || { info "ssh-keygen cannot read this key"; return; }
  while read -r n bits type; do
    case $type in
      RSA*) type=$(sized RSA "$bits") ;;
      ECDSA*) case $bits in 256|384|521) type=P-$bits ;; esac ;;
      DSA*) type=DSA-$bits ;;
      ML-DSA*|MLDSA*) type=$(mldsa_name "$type") ;;
    esac
    if [ "$n" -gt 1 ]; then chk "$type" "$2 (x$n)"; else chk "$type" "$2"; fi
  done <"$WORK/ssh"
}

pgp_cipher() { case $1 in 1) echo IDEA ;; 2) echo 3DES ;; 3) echo CAST5 ;; 4) echo BLOWFISH ;; 7) echo AES-128 ;; 8) echo AES-192 ;; 9) echo AES-256 ;; 10) echo TWOFISH ;; 11|12|13) echo CAMELLIA ;; *) echo "PGP-cipher-$1" ;; esac; }
pgp_hash() { case $1 in 1) echo MD5 ;; 2) echo SHA1 ;; 3) echo RIPEMD160 ;; 8) echo SHA256 ;; 9) echo SHA384 ;; 10) echo SHA512 ;; 11) echo SHA224 ;; 12) echo SHA3-256 ;; 14) echo SHA3-512 ;; *) echo "PGP-hash-$1" ;; esac; }

check_pgp() {
  local line a c curve
  have gpg || { info "gpg not found, PGP data not checked"; return; }
  mkdir -p "$WORK/gpg"; chmod 700 "$WORK/gpg"
  # --list-only: look at the packets, do not try to decrypt
  gpg --homedir "$WORK/gpg" --batch --no-autostart --list-only --list-packets "$1" 2>/dev/null |
    awk '
      /^:/ {kind=$0; algo=""; if (match($0,/algo [0-9]+/)) algo=substr($0,RSTART+5,RLENGTH-5)}
      /^:symkey enc packet/ {match($0,/cipher [0-9]+/); print "cipher", substr($0,RSTART+7,RLENGTH-7)
                             if (match($0,/hash [0-9]+/)) print "s2k", substr($0,RSTART+5,RLENGTH-5)}
      /^:encrypted data packet/ {enc=1} /mdc(_method)?: *[1-9]/ {mdc=1} /^:aead encrypted/ {mdc=1}
      /version 4, algo|version 5, algo|version 6, algo/ && kind ~ /key packet/ {
         match($0,/algo [0-9]+/); algo=substr($0,RSTART+5,RLENGTH-5)}
      /^[ \t]+digest algo/ && kind ~ /^:signature/ {d=$3; sub(/,/,"",d); print "hash", d}
      /^:pubkey enc packet/ {want=1} /^:(public|secret) (sub )?key packet/ {want=1}
      /^[ \t]+(pkey\[0\]|data(\[0\])?):/ && want {b=0; if (match($0,/\[[0-9]+ bits\]/)) b=substr($0,RSTART+1,RLENGTH-7)
         o="-"; if ($0 ~ /\(1\./) o=$(NF-1); print "key", algo, b, o; want=0}
      END {if (enc && !mdc) print "nomdc"}' | sort -u >"$WORK/pgp"
  [ -s "$WORK/pgp" ] || { info "gpg found no readable packets"; return; }
  while read -r line a c curve; do
    case $line in
      cipher) chk "$(pgp_cipher "$a")" "PGP encryption" ;;
      s2k) info "passphrase hash: $(pgp_hash "$a")" ;;
      hash) chk "$(pgp_hash "$a")" "PGP signature hash" ;;
      nomdc) chk NO-MDC "PGP integrity" ;;
      key) case $a in
             1|2|3) c=$(( (c + 63) / 64 * 64 )); chk "$(sized RSA "$c")" "PGP key" ;;
             16|20) chk ELGAMAL "PGP key" ;;
             17) chk "DSA-$c" "PGP key" ;;
             18|19|22|25|27) case $curve in
                 cv25519|Curve25519|X25519) chk X25519 "PGP key" ;;
                 -) if [ "$a" = 18 ]; then info "encrypted to an ECDH key; the curve is not stored in the message"
                    elif [ "$a" = 25 ]; then chk X25519 "PGP key"
                    elif [ "$a" = 27 ]; then chk ED25519 "PGP key"
                    else chk "PGP-EC-unknown-curve" "PGP key"; fi ;;
                 *) chk "$(curve_name "$curve")" "PGP key" ;; esac ;;
             *) chk "PGP-algorithm-$a" "PGP key" ;;
           esac ;;
    esac
  done <"$WORK/pgp"
}

check_luks() {
  local h t v b
  h=$(head -c 208 "$1" | to_hex)
  field() { from_hex "$(printf '%s' "${h:$1*2:$2*2}" | sed 's/\(\(..\)*\)/\1/; s/\(00\)*$//')"; }
  if [ "${h:12:4}" = 0001 ]; then
    t=$(field 8 32); v=$(field 40 32); b=$((16#${h:216:8} * 8))
    case $v in xts*) b=$((b/2)) ;; esac
    chk "$(upper "$t")-$b-$v" "LUKS1 encryption"
    chk "HMAC-$(upper "$(field 72 32)")" "LUKS1 key derivation"
  else
    # LUKS2 keeps JSON after the 4 KiB binary header
    t=$(head -c 1048576 "$1" | tail -c +4097 | tr -d '\000' | grep -aoE '^\{.*' | head -1)
    b=$(printf '%s' "$t" | grep -oE '"key_size":[0-9]+' | head -1 | tr -dc 0-9); b=$(( ${b:-0} * 8 ))
    for v in $(printf '%s' "$t" | grep -oE '"encryption":"[^"]+"' | cut -d'"' -f4 | sort -u); do
      case $v in *xts*) chk "$(upper "${v%%-*}")-$((b/2))-${v#*-}" "LUKS2 encryption" ;;
                 *) chk "$(upper "${v%%-*}")-$b-${v#*-}" "LUKS2 encryption" ;; esac
    done
    for v in $(printf '%s' "$t" | grep -oE '"type":"(argon2id?|pbkdf2)"' | cut -d'"' -f4 | sort -u); do
      chk "$v" "LUKS2 key derivation"
    done
  fi
}

check_age() {
  local s
  for s in $(sed -n '1,/^---/p' "$1" 2>/dev/null | sed -n 's/^-> \([^ ]*\).*/\1/p' | sort -u); do
    case $s in
      X25519) chk X25519 "age recipient" ;; scrypt) chk scrypt "age passphrase" ;;
      ssh-ed25519) chk X25519 "age recipient (ssh)" ;; ssh-rsa) info "encrypted to an ssh-rsa key, size not stored" ;;
      *-grease) ;; *) chk "$s" "age recipient" ;;
    esac
  done
  chk ChaCha20-Poly1305 "age encryption"
}

check_zip() {
  local z s
  have zipinfo || { info "zipinfo not found, ZIP encryption not checked"; return 0; }
  # Fifth column: first letter is a capital for encrypted entries
  z=$(zipinfo -l "$1" 2>/dev/null | awk '$1 ~ /^[-dl?]/ && $5 ~ /^[BT]/ {print}')
  [ -n "$z" ] || return 1
  if printf '%s\n' "$z" | grep -qiE ' (u099|aes)'; then
    s=$(head -c 65536 "$1" | to_hex | grep -oE '019907000[12]00414[5]0[123]' | head -1)
    case $s in *01) chk AES-128 "ZIP encryption" ;; *02) chk AES-192 "ZIP encryption" ;;
               *03) chk AES-256 "ZIP encryption" ;; *) info "AES-encrypted ZIP, key size not found" ;; esac
  else chk ZipCrypto "ZIP encryption"; fi
}

check_pdf() {
  local e v l
  grep -aq '/Encrypt' "$1" || return 1
  # The lines around the encryption dictionary are enough
  e=$(tr '\r\000' '\n ' <"$1" | grep -a -B15 -A15 '/Filter */Standard' | head -100)
  v=$(printf '%s' "$e" | grep -aoE '/V +[1-6]' | head -1 | tr -dc 0-9)
  case $e in
    */AESV3*) chk AES-256 "PDF encryption" ;;
    */AESV2*) chk AES-128 "PDF encryption" ;;
    *) case $v in
         1) chk RC4-40 "PDF encryption" ;;
         2|3|4) l=$(printf '%s' "$e" | grep -aoE '/Length +(40|56|64|80|96|112|128)([^0-9]|$)' | head -1 | tr -dc 0-9); chk "RC4-${l:-40}" "PDF encryption" ;;
         *) info "encrypted PDF, algorithm not recognised" ;;
       esac ;;
  esac
}

check_der() {
  local t off lvl2
  t=$(openssl asn1parse -inform DER -in "$1" 2>/dev/null) || return 1
  # Encrypted formats first: OpenSSL 3 "x509" also opens PKCS#12, and would stop
  # to ask for its password.
  if printf '%s' "$t" | grep -q 'OBJECT *:\(PBES2\|pbeWith\)'; then check_pbe "$t"; return; fi
  if printf '%s' "$t" | grep -q 'OBJECT *:pkcs7-data'; then           # PKCS#12
    info "PKCS#12 container (contents need a password)"
    off=$(printf '%s\n' "$t" | awk -F: '/OCTET STRING/{print $1+0; exit}')
    t="$t
$(openssl asn1parse -inform DER -in "$1" -strparse "$off" -out "$WORK/safe.der" 2>/dev/null)"
    for off in $(openssl asn1parse -inform DER -in "$WORK/safe.der" 2>/dev/null |
                 awk -F: '/pkcs7-data/{w=1} /OCTET STRING/&&w{print $1+0; w=0}'); do
      lvl2=$(openssl asn1parse -inform DER -in "$WORK/safe.der" -strparse "$off" 2>/dev/null)
      t="$t
$lvl2"
    done
    check_pbe "$t"
    off=$(printf '%s\n' "$t" | sed -n 's/.*OBJECT *:\(sha[0-9a-z-]*\|md5\)$/\1/p' | head -1)
    [ -n "$off" ] && chk "HMAC-$(hash_name "$off")" "PKCS#12 MAC"
    return 0
  fi
  if openssl x509 -inform DER -in "$1" -noout -passin pass: 2>/dev/null; then check_cert "$1" DER; return; fi
  if openssl req -inform DER -in "$1" -noout 2>/dev/null; then check_cert "$1" DER req; return; fi
  t=$(openssl pkey -inform DER -in "$1" -noout -text_pub -passin pass: 2>/dev/null) ||
    t=$(openssl pkey -pubin -inform DER -in "$1" -noout -text_pub 2>/dev/null) || return 1
  chk_pubkey "$t" "key"
}

# check_content FILE - recognise the format; false if there is no crypto we know
check_content() {
  local f=$1 m
  m=$(head -c 16 "$f" 2>/dev/null | to_hex)
  case $m in
    '') return 1 ;;
    4c554b53babe*) check_luks "$f"; return ;;
    504b0304*) check_zip "$f"; return ;;
    25504446*) check_pdf "$f"; return ;;
    53616c7465645f5f*) info "'openssl enc' output: the format does not record which cipher was used"; return ;;
    6167652d656e6372*) check_age "$f"; return ;;
    7f454c46*|cffaedfe*|cafebabe*|89504e47*|ffd8ff*|1f8b*) return 1 ;;
  esac
  if grep -aqiE '^[[:space:]]*\[(Interface|Peer)\]' "$f" && grep -aqiE '^[[:space:]]*(PrivateKey|PublicKey)[[:space:]]*=' "$f"; then
    check_wg_config "$f"; return
  fi
  if grep -aqE '^[[:space:]]*(remote|dev|client|server|data-ciphers)([[:space:]]|$)' "$f" &&
     grep -aqE '^[[:space:]]*(<?ca>?|<?tls-(auth|crypt)|data-ciphers|cipher|tls-(client|server)|<?secret>?|remote-cert-tls)([[:space:]]|>|$)' "$f"; then
    check_ovpn_config "$f"; return
  fi
  if grep -aq '^-----BEGIN ' "$f"; then check_pem "$f"; return; fi
  if grep -aqE '(^|[[:space:]])(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp[0-9]+|sk-(ssh|ecdsa)[^ ]*|ssh-mldsa[^ ]*) AAAA' "$f"; then
    check_ssh_pub "$f" "SSH public key"; return
  fi
  case $m in
    30[0-7]*|308[0-4]*) check_der "$f"; return ;;
    8[4-9c]*|9[0-9a-f]*|a[0-9a-f]*|c[0-9a-f]*|d[0-9a-f]*)          # binary PGP packet header
      case $f in *.gpg|*.pgp|*.sig|*.key) check_pgp "$f"; return ;; esac ;;
  esac
  return 1
}

check_file() {
  local f skipped=0 total=0
  case $1 in -*) set -- "./$1" ;; esac     # or find would read the name as an option
  if [ -d "$1" ]; then
    # Buffer each file's output so that files without crypto print nothing.
    while IFS= read -r -d '' f <&7; do
      total=$((total+1))
      check_content "$f" >"$WORK/out.txt" 2>&1
      if [ -s "$WORK/out.txt" ]; then title "file $f"; cat "$WORK/out.txt"; else skipped=$((skipped+1)); fi
    done 7< <(find "$1" -type d -name .git -prune -o -type f -print0 2>/dev/null)
    title "directory $1"
    info "$total file(s) scanned, $skipped with nothing to report"
  elif [ -r "$1" ] && [ -f "$1" ]; then
    title "file $1"
    check_content "$1" || info "no cryptographic format recognised"
  else
    title "file $1"; err "cannot read it"
  fi
}

# ============================================================================
usage() { cat <<'EOF'
Usage: crypt-check.sh [options] COMMAND TARGET...

Commands:
  file PATH...             certificates, requests, keys (PEM, DER, PKCS#12, SSH),
                           PGP, age, LUKS, ZIP, PDF, .ovpn and WireGuard configs.
                           Directories are searched recursively.
  https HOST[:PORT]...     TLS versions, key exchange, ciphers, certificates.
                           URLs work too.
  ssh HOST[:PORT]...       key exchange, host keys, ciphers, MACs (default port 22).
                           No login is attempted.
  openvpn HOST[:PORT][/tcp]...   probe an endpoint (default 1194/udp)
  openvpn PROFILE.ovpn...  check the profile, then probe its remotes. Needed for
                           servers with tls-auth, tls-crypt or tls-crypt-v2.
  wireguard FILE.conf | HOST:PORT | INTERFACE...
  list                     print the algorithm dictionary

Options:
  -d, --dict FILE     extra dictionary entries, checked before the built-in ones
                      (STATUS|PATTERN|SOURCE|NOTE, see 'list')
  -q, --quiet         hide SAFE and INTERIM findings
  -t, --timeout SEC   network timeout (default 6)
  -h, --help

Exit status: 0 nothing worse than INTERIM, 1 DEPRECATED, OBSOLETE or UNKNOWN
found, 2 a target could not be checked or wrong usage.

Only probe servers you are allowed to test: a scan makes dozens of connections.
EOF
}

main() {
  local cmd t
  while [ $# -gt 0 ]; do
    case $1 in
      -d|--dict) [ $# -ge 2 ] && [ -r "$2" ] || { echo "--dict needs a readable file" >&2; exit 2; }; DICT_EXTRA=$2; shift 2 ;;
      -q|--quiet) VERBOSE=0; shift ;;
      -t|--timeout) case ${2:-} in ''|0|*[!0-9]*) echo "--timeout needs a number" >&2; exit 2 ;; esac; TIMEOUT=$2; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      --) shift; break ;;
      -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
      *) break ;;
    esac
  done
  [ $# -ge 1 ] || { usage >&2; exit 2; }
  cmd=$1; shift
  load_dictionary
  if [ "$cmd" = list ]; then
    awk -F'|' '{printf "%-11s %-22s %-5s %s\n", $1, $2, $3, $4}' "$WORK/dict"; exit 0
  fi
  case $cmd in file|https|ssh|openvpn|wireguard) ;; *) echo "unknown command: $cmd" >&2; usage >&2; exit 2 ;; esac
  [ $# -ge 1 ] || { echo "$cmd: no target given" >&2; exit 2; }
  have openssl || { echo "openssl is required" >&2; exit 2; }
  for t in "$@"; do "check_$cmd" "$t"; done

  printf '\n%sSummary:%s %d safe, %d interim, %d deprecated, %d obsolete, %d unknown' \
    "$C_B" "$C_0" $N_SAFE $N_INTERIM $N_DEPRECATED $N_OBSOLETE $N_UNKNOWN
  [ $ERRORS -gt 0 ] && printf ', %d error(s)' $ERRORS
  echo
  [ $ERRORS -gt 0 ] && exit 2
  [ "$WORST" -ge 2 ] && exit 1
  exit 0
}
main "$@"
