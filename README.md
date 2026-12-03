# pqc

A command-line tool that audits systems for quantum-vulnerable cryptography and tells you how to move to post-quantum cryptography (PQC).

It scans:

- **Network endpoints** over SSH and TLS, checking whether the server negotiates hybrid PQC key exchange.
- **The local host**: OpenSSH and OpenSSL versions, SSH configs and public keys, and X.509 certificates.
- **Source code, dependency manifests, and compiled binaries** for classical or weak crypto.
- **Embedded firmware and MCU SDK configs** (ESP-IDF, mbedTLS, wolfSSL, Zephyr, MCUboot).

Each finding maps to a rule ID. Run `pqc explain <rule-id>` for the risk, concrete fix steps, and references to NIST, NSA CNSA 2.0, and vendor documentation.

The rules follow NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), and the NSA CNSA 2.0 guidance.

> **Status:** early release (0.2.0). Detection is heuristic. Treat findings as leads to verify, not as a compliance certification.

## Install

Build from source with a recent stable Rust toolchain:

```sh
git clone https://github.com/justinrclarke/pqc.git
cd pqc
cargo install --path .
```

Or run it without installing:

```sh
cargo run --release -- scan host
```

## Usage

```
pqc [GLOBAL OPTIONS] <COMMAND>
```

### Commands

| Command | What it does |
| --- | --- |
| `pqc scan network <targets...>` | Probes live endpoints. Accepts `ssh://host:22`, `https://host:443`, `tls://host:port`, or `host:port` (port 22 is treated as SSH, anything else as TLS). |
| `pqc scan host [--cert-path <path>]...` | Checks local `ssh` and `openssl` versions, `~/.ssh/config`, `/etc/ssh/sshd_config`, `~/.ssh/*.pub`, and certificates in the given paths. |
| `pqc scan code [path]` | Scans source files, dependency manifests, and compiled binaries. Defaults to `.`. |
| `pqc scan embedded [path]` | Scans firmware images (`.elf`, `.bin`, `.hex`) and MCU SDK configs. Defaults to `.`. |
| `pqc scan all [path] [--network <target>]...` | Runs host, code, and embedded scans on `path`, plus network probes if any `--network` targets are given. |
| `pqc explain <rule-id>` | Prints the playbook for a rule. Use `pqc explain list` to see all rule IDs. |

### Global options

| Option | Description |
| --- | --- |
| `-f, --format <terminal\|json\|sarif\|prompt>` | Output format. Default: `terminal`. Use `prompt` for a copy-pasteable AI agent fix prompt. |
| `--ai-prompt` | Append a copy-pasteable AI agent fix prompt to terminal output, or render a rule's AI prompt with `explain`. |
| `-o, --output <file>` | Write the report to a file instead of stdout. |
| `--fail-on <info\|medium\|high\|critical>` | Exit with status 1 if any finding is at or above this severity. Useful in CI. |
| `--timeout <seconds>` | Network connect and read timeout. Default: `5`. |

### Examples

```sh
# Audit this machine's SSH and OpenSSL setup and certificates
pqc scan host --cert-path /etc/ssl/certs

# Check remote servers for hybrid PQC key exchange
pqc scan network ssh://bastion.example.com:22 https://example.com:443

# Scan a repository and fail the build on any HIGH or CRITICAL finding
pqc scan code . --format sarif -o pqc.sarif --fail-on high

# Scan firmware and MCU configs
pqc scan embedded ./firmware

# Look up how to fix a finding
pqc explain PQC-SSH-001
```

## Rules

| Rule ID | Area | Finding |
| --- | --- | --- |
| `PQC-SSH-001` | Network (SSH) | Server does not offer a post-quantum KEX algorithm. |
| `PQC-SSH-002` | Network (SSH) | Server offers hybrid PQC KEX (informational). |
| `PQC-TLS-001` | Network (TLS) | Endpoint negotiates classical key exchange instead of `X25519MLKEM768`. |
| `PQC-TLS-002` | Network (TLS) | Endpoint negotiates hybrid PQC key exchange (informational). |
| `PQC-HOST-001` | Host | OpenSSH or OpenSSL is too old for native ML-KEM. |
| `PQC-HOST-002` | Host | SSH config forces classical-only KEX, or a public key uses a classical algorithm (RSA, DSA, ECDSA, Ed25519). |
| `PQC-HOST-003` | Host | X.509 certificate is signed with a classical algorithm. |
| `PQC-CODE-001` | Code | Source uses RSA, ECDSA/ECDH, Ed25519, SHA-1/MD5, or AES-128. |
| `PQC-CODE-002` | Code | Dependency manifest pins a classical-only crypto package. |
| `PQC-BIN-001` | Binary | Compiled binary imports classical crypto symbols. |
| `PQC-EMB-001` | Embedded | Firmware or MCU config uses classical crypto, or enables PQC (informational). |

Findings are classified as `QUANTUM-SAFE`, `HYBRID-PQC`, `VULNERABLE` (Shor-breakable public-key crypto), or `WEAK` (Grover-weakened or broken symmetric/hash primitives).

The report includes a 0-100 PQC readiness score. It drops with the number of critical, high, and medium findings, and rises with the share of findings that are quantum-safe or hybrid.

## Output formats

- **terminal**: colored summary, findings table, and the top remediation steps.
- **json**: the full report, including summary counts and every finding.
- **sarif**: SARIF 2.1.0 with rule metadata and remediation text, for GitHub Code Scanning and other CI tools.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed, and no `--fail-on` threshold was hit. |
| `1` | A finding met the `--fail-on` threshold, or `explain` got an unknown rule ID. |
| `2` | Runtime error, such as an unreadable output path. |

## Limitations

- **Heuristic matching.** Source and binary checks match names and byte patterns. Expect some false positives, such as a variable named `rsa_key` in a test fixture.
- **Network probes are partial.** The TLS probe sends a single synthetic ClientHello and reads the selected group. It does not validate certificates or complete a handshake. The SSH probe reads the server's KEX list only.
- **Host checks depend on the local tools.** Version checks call `ssh -V` and `openssl version` on your `PATH`. Only the SSH locations listed above are read.
- **`.hex` files are not fully supported.** Intel HEX is ASCII text, so the byte-pattern checks will not find OIDs in it. Convert to `.bin` or `.elf` first.
- **Binary parsing in `scan code` is size-limited.** Only files between 64 bytes and 50 MB are parsed as ELF, Mach-O, or PE.
- **Not a substitute for a migration plan.** Use the findings to prioritize work, then follow the playbook and your vendor's guidance.

## Development

```sh
cargo build
cargo test
```

The integration tests live in [`tests/integration_tests.rs`](tests/integration_tests.rs). They cover policy classification, SSH KEXINIT parsing, TLS ClientHello and HelloRetryRequest parsing, config and firmware scanning, and the JSON and SARIF reporters.

## License

Licensed under either of

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option.
