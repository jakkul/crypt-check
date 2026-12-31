# crypt-check

A bash script that reports which cryptographic algorithms files, HTTPS, SSH,
OpenVPN and WireGuard endpoints use, and rates each one against a built-in dictionary.

This script checks whether the cryptography being used is considered safe as of 31st Dec of 2026.

## Requirements

- bash 3.2 or newer (the stock macOS version is enough)
- `openssl` or LibreSSL, plus `od`, `awk`, `sed`, `grep`
- Optional: `ssh-keygen` and `ssh-keyscan` (SSH keys), `gpg` (PGP files), `zipinfo` (ZIP files),
  `wg` (local WireGuard interfaces)

Tested on Linux (Ubuntu with bash 5.3, OpenSSL 3.5; also with BusyBox tools) and on
macOS with bash 3.2 and 5.3.

Yes, I vibed it.

## Usage

```sh
./crypt-check.sh file ~/certs id_rsa backup.zip   # directories are recursive
./crypt-check.sh https example.com example.org:8443
./crypt-check.sh ssh example.com example.org:2222 # no login is attempted
./crypt-check.sh openvpn vpn.example.com:1194     # UDP; add /tcp for TCP
./crypt-check.sh openvpn client.ovpn              # check profile, probe its remotes
./crypt-check.sh wireguard wg0.conf               # or HOST:PORT, or an interface
./crypt-check.sh list                             # print the dictionary
```

Options go before the command:

| Option | Meaning |
|---|---|
| `-d`, `--dict FILE` | extra dictionary entries, checked before the built-in ones |
| `-q`, `--quiet` | hide SAFE and INTERIM findings |
| `-t`, `--timeout SEC` | network timeout, default 6 |
| `-h`, `--help` | help |

Set `NO_COLOR=1` to turn colours off.

| Exit status | Meaning |
|---|---|
| 0 | nothing worse than INTERIM |
| 1 | something DEPRECATED, OBSOLETE or UNKNOWN was found |
| 2 | wrong usage, or a check failed or was incomplete |

If a scan both finds problems and has a failed check, the status is 2.

## Warning: test only your own or trusted servers and profiles

Scanning can put **you** at risk, not only the server, above all with OpenVPN:

- **Profiles**: an `.ovpn` file decides which local files the script reads and which
  servers it contacts. Do not run `openvpn PROFILE.ovpn` on a profile from a source you
  do not trust. Versions before 2026-12-31 could be tricked into sending a private key
  to an attacker's server. That hole is closed, but others may exist.
- **Servers**: a hostile server can send unlimited data and fill your disk, or keep an
  OpenVPN scan running forever. Stop it with Ctrl-C.
- **Shared computers**: while an OpenVPN scan runs, other users of the same computer may
  see the profile's `tls-auth` or `tls-crypt` key in the process list.

Also, only scan servers you are allowed to test: HTTPS and OpenVPN scans make dozens of
connections, SSH scans a handful.

## Ratings

| Status | Meaning |
|---|---|
| SAFE | fine to use, no planned retirement |
| INTERIM | accepted today, but has an end date or a better replacement |
| DEPRECATED | still works, migrate away now |
| OBSOLETE | broken or withdrawn, stop using |
| UNKNOWN | not in the dictionary |

Sources, shown in brackets next to a finding:

- **CISA**: [USG Follow-Up Joint Statement on Post Quantum Cryptography](https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography),
  2026-12-30. Deprecates DSA, Diffie-Hellman groups 22-24, pairing-based
  cryptography, and prime-field curves other than P-384 and P-521 (so P-256,
  Ed25519 and X25519).
- **NIST**: [crypto transitions](https://csrc.nist.gov/projects/crypto-transitions),
  as updated 2026-12-30. RSA-2048 and larger, P-384 and P-521 are deprecated from
  2029 and disallowed from 2033 (old signatures may still be verified).
- **IETF**: the RFC named in the note.
- No source: general practice, this script's own judgement.

X448 and Ed448 are rated DEPRECATED by the CISA wording, although NIST accepts
Ed448 through 2028.

### Changing the dictionary

Edit `dictionary()` at the top of the script, or pass a file with `--dict`. One entry
per line, first match wins, and patterns are shell globs written in upper case:

```
STATUS|PATTERN|SOURCE|NOTE
SAFE|ED25519|-|accepted by our policy until 2027
```

The dictionary is a snapshot and does not update itself.

## What is checked

- **Files**: certificates, requests, CRLs and keys (PEM, DER, PKCS#12), SSH keys,
  `authorized_keys`, PGP, age, LUKS, ZIP, PDF, OpenVPN and WireGuard configs.
  Source code and server configs (nginx, sshd) are not searched.
- **HTTPS**: TLS versions, key-exchange groups, cipher suites and certificates.
- **SSH**: protocol version, key exchange, host key types and sizes, ciphers, MACs,
  and whether the server lacks the fix for the Terrapin attack.
- **OpenVPN**: the same as HTTPS, inside the control channel. Supports plain, `tls-auth`,
  `tls-crypt` and `tls-crypt-v2` servers over UDP and TCP.
- **WireGuard**: its fixed algorithms, and whether each peer has a `PresharedKey`.

## Reading the results

- Most websites show DEPRECATED findings because they still accept X25519 and P-256
  as a fallback. The line "server's choice when offered everything" shows what an
  up-to-date client gets; `X25519MLKEM768` there is the post-quantum option.
- Most SSH servers also show DEPRECATED findings, for `curve25519-sha256` and
  Ed25519 host keys. `mlkem768x25519-sha256` in the list is the post-quantum option.
- WireGuard is always DEPRECATED, because X25519 is built into the protocol. A
  `PresharedKey` helps to compensate.
- `INCOMPLETE` means some offers got no answer in time, so findings may be missing.
  Try again with a longer `--timeout`.

## Tests

`./test.sh` checks the script with throwaway keys and local servers, in about 15 seconds,
without root. It needs `perl` and `ssh-keygen`; tests that need `gpg`, `cryptsetup`, `sshd`,
`openvpn`, `python3`, `zip` or `shellcheck` are skipped if those are missing.

The age and PDF samples are hand-made, not written by real tools. OpenVPN scans are stopped
once the TLS versions are known, because a whole one takes about a minute. Local WireGuard
interfaces (`wg`) are not tested.

## Limits

- OpenVPN servers with `tls-auth` or `tls-crypt` ignore strangers: pass the `.ovpn`
  profile, which must contain or point to the key.
- The OpenVPN data-channel cipher is agreed after login and cannot be seen from
  outside. Only the ciphers listed in a profile are reported.
- An OpenVPN server certificate can be read only if the server accepts TLS 1.2 or older.
- A remote port cannot be confirmed to be WireGuard, which never answers strangers.
- For encrypted private keys and PKCS#12 files, only the encryption is reported, not
  the key inside.
- In tests, websites took about 3-100 seconds and OpenVPN over UDP about 50.
