#[derive(Debug, Clone)]
pub struct Playbook {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub risk: &'static str,
    pub summary: &'static str,
    pub steps: &'static [&'static str],
    pub agent_guardrails: &'static [&'static str],
    pub agent_verify: &'static [&'static str],
    pub references: &'static [&'static str],
}

pub static PLAYBOOKS: &[Playbook] = &[
    Playbook {
        rule_id: "PQC-SSH-001",
        title: "SSH Server Lacks Post-Quantum Key Exchange",
        risk: "Classical SSH key exchange (Curve25519, ECDH, DH) is vulnerable to Harvest-Now-Decrypt-Later (HNDL) attacks via Shor's algorithm.",
        summary: "Upgrade to OpenSSH >= 9.9 and enable mlkem768x25519-sha256 in /etc/ssh/sshd_config.",
        steps: &[
            "1. Upgrade OpenSSH server and client to >= 9.9 (which enables mlkem768x25519-sha256 by default) or >= 9.0 for sntrup761x25519-sha512@openssh.com.",
            "2. In /etc/ssh/sshd_config, explicitly prioritize hybrid PQC KEX:\n   KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
            "3. Validate and reload SSHD:\n   sudo sshd -t && sudo systemctl reload sshd",
            "4. Verify with: ssh -vv user@host 2>&1 | grep 'kex: algorithm'",
        ],
        agent_guardrails: &[
            "Check `sshd -V` and `ssh -Q kex` before editing `/etc/ssh/sshd_config`—never add a KEX algorithm the installed OpenSSH does not support.",
            "Always keep `curve25519-sha256` as a fallback so older SSH clients are not locked out.",
            "Run `sudo sshd -t` before reloading `sshd`, and keep an active SSH session open until a new login succeeds.",
        ],
        agent_verify: &[
            "`sudo sshd -t` exits 0 with no syntax errors.",
            "A new SSH connection succeeds and `ssh -vv user@host 2>&1 | grep 'kex: algorithm'` shows `mlkem768x25519-sha256` or `sntrup761x25519-sha512@openssh.com`.",
            "`pqc scan network ssh://host:22` reports `PQC-SSH-002` (HYBRID-PQC).",
        ],
        references: &[
            "NSA CNSA 2.0: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/",
            "NIST FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final",
            "OpenSSH 9.9 Release Notes: https://www.openssh.com/txt/release-9.9",
        ],
    },
    Playbook {
        rule_id: "PQC-SSH-002",
        title: "SSH Server Uses Hybrid PQC Key Exchange",
        risk: "Informational: hybrid PQC protects session confidentiality against HNDL attacks.",
        summary: "Hybrid PQC key exchange is active. Monitor OpenSSH releases for ML-DSA host key support.",
        steps: &[
            "1. Keep OpenSSH updated to prefer standardized mlkem768x25519-sha256 over sntrup761x25519.",
            "2. Plan host key rotation once standardized PQC SSH host key algorithms (ML-DSA) are ratified.",
        ],
        agent_guardrails: &["No changes required; do not remove hybrid PQC KEX from sshd_config."],
        agent_verify: &["`pqc scan network ssh://host:22` continues to report HYBRID-PQC."],
        references: &[
            "NIST FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final",
        ],
    },
    Playbook {
        rule_id: "PQC-TLS-001",
        title: "TLS Endpoint Lacks Post-Quantum Hybrid Key Exchange",
        risk: "Classical TLS key exchange (X25519/ECDHE/RSA) allows recorded traffic to be decrypted later by a cryptanalytically relevant quantum computer.",
        summary: "Enable TLS 1.3 with X25519MLKEM768 (0x11EC) via OpenSSL 3.5+, BoringSSL, rustls+aws-lc-rs, or Cloudflare.",
        steps: &[
            "1. Ensure TLS 1.3 is enabled on your reverse proxy / load balancer / CDN.",
            "2. Nginx (with OpenSSL 3.5+):\n   ssl_protocols TLSv1.3;\n   ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
            "3. Rust (rustls 0.23+ with aws-lc-rs): enable the `aws-lc-rs` crypto provider which negotiates X25519MLKEM768 by default.",
            "4. Cloudflare: Project Quantum Leap enables X25519MLKEM768 automatically at the edge; also enable PQC to your origin.",
        ],
        agent_guardrails: &[
            "Verify the proxy's linked TLS library supports `X25519MLKEM768` (e.g., `nginx -V` / `openssl version`) before editing configs.",
            "Keep `X25519:prime256v1` in `ssl_ecdh_curve` so non-PQC browsers and API clients continue to connect.",
            "Always run config validation (e.g., `nginx -t`) before reloading the server.",
        ],
        agent_verify: &[
            "Config test (`nginx -t` or equivalent) passes cleanly.",
            "HTTPS requests from standard `curl` still succeed.",
            "`pqc scan network https://host:443` reports `PQC-TLS-002` (`X25519MLKEM768`).",
        ],
        references: &[
            "Cloudflare Project Quantum Leap: https://blog.cloudflare.com/project-quantum-leap/",
            "Red Hat PQC Guide: https://www.redhat.com/en/topics/security/post-quantum-cryptography",
            "IETF TLS Hybrid Key Exchange: draft-ietf-tls-ecdhe-mlkem",
        ],
    },
    Playbook {
        rule_id: "PQC-TLS-002",
        title: "TLS Endpoint Negotiated Hybrid PQC Key Exchange",
        risk: "Informational: session key exchange is protected by hybrid ML-KEM.",
        summary: "Hybrid PQC TLS key exchange is active. Track CA/Browser Forum timelines for ML-DSA certificates.",
        steps: &[
            "1. Ensure all origin and internal service-mesh hops also enable X25519MLKEM768.",
            "2. Monitor your CA for ML-DSA / composite X.509 certificate issuance.",
        ],
        agent_guardrails: &["No changes required; do not disable TLS 1.3 or X25519MLKEM768."],
        agent_verify: &["`pqc scan network https://host:443` continues to report HYBRID-PQC."],
        references: &[
            "Cloudflare Project Quantum Leap: https://blog.cloudflare.com/project-quantum-leap/",
        ],
    },
    Playbook {
        rule_id: "PQC-HOST-001",
        title: "Local OpenSSH or OpenSSL Version Lacks Native PQC",
        risk: "Outdated system crypto libraries cannot negotiate standardized FIPS 203 ML-KEM or FIPS 204 ML-DSA.",
        summary: "Upgrade OpenSSH to >= 9.9 and OpenSSL to >= 3.5 (or configure oqsprovider).",
        steps: &[
            "1. macOS (Homebrew): brew install openssh openssl@3",
            "2. RHEL / Fedora: dnf upgrade openssh openssl && update-crypto-policies --set DEFAULT:TEST-PQ",
            "3. Ubuntu / Debian: upgrade to latest LTS/backports providing OpenSSH >= 9.9 and OpenSSL >= 3.5.",
        ],
        agent_guardrails: &[
            "Do not overwrite OS-managed system binaries in `/usr/bin` directly; use the system package manager or Homebrew.",
            "Confirm `PATH` order if installing Homebrew OpenSSH/OpenSSL alongside macOS system binaries.",
        ],
        agent_verify: &[
            "`ssh -V` reports OpenSSH >= 9.9.",
            "`openssl version` reports OpenSSL >= 3.5.",
            "`pqc scan host` shows both under PASSED.",
        ],
        references: &[
            "Red Hat PQC Guide: https://www.redhat.com/en/topics/security/post-quantum-cryptography",
        ],
    },
    Playbook {
        rule_id: "PQC-HOST-002",
        title: "Local SSH Config or Key Uses Quantum-Vulnerable Cryptography",
        risk: "Classical SSH keys (RSA, DSA, ECDSA, Ed25519) can be forged by a future quantum computer. A classical KexAlgorithms override in ssh_config or sshd_config also stops the client and server from agreeing on a hybrid PQC key exchange.",
        summary: "Keep session key exchange hybrid PQC, and plan to move SSH keys to PQC-capable key types as OpenSSH supports them.",
        steps: &[
            "1. Check which key types your OpenSSH client can generate: `ssh -Q key`. Look for post-quantum signature types (ML-DSA). If none are listed, keep using Ed25519 and recheck after upgrades.",
            "2. Keep session key exchange hybrid PQC. Only if `ssh -Q kex` lists these names, add to ~/.ssh/config:\n   Host *\n       KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
            "3. Replace DSA keys and RSA keys shorter than 3072 bits now. `ssh-keygen -t ed25519` is a strong, widely supported choice today. Use `ssh-keygen -t rsa -b 4096` only where Ed25519 is not supported.",
            "4. When a PQC key type is available, generate a replacement with `ssh-keygen -t <pqc-type> -f ~/.ssh/<name>`, install it with `ssh-copy-id -i ~/.ssh/<name>.pub user@host`, then remove the old public key from the server's authorized_keys.",
            "5. Classical signature keys (Ed25519, ECDSA, RSA) are less urgent than key exchange. A quantum attacker would have to forge a live login, not decrypt recorded traffic. Plan to rotate them once PQC key types are supported.",
        ],
        agent_guardrails: &[
            "NEVER delete or overwrite an existing SSH private key (`~/.ssh/id_*`) before confirming the replacement key works on every target host.",
            "Run `ssh -Q key` first; if no PQC key type (e.g., ML-DSA) is supported by the installed OpenSSH, do NOT invent a key type—leave Ed25519 keys intact and report that OpenSSH does not yet support PQC user keys.",
            "If editing `~/.ssh/config`, verify `ssh -G localhost | grep kexalgorithms` succeeds without parse errors.",
        ],
        agent_verify: &[
            "`ssh -Q key` and `ssh -Q kex` were checked before making changes.",
            "`ssh -G localhost >/dev/null` exits 0 (valid `~/.ssh/config`).",
            "Existing SSH connections still authenticate cleanly.",
        ],
        references: &[
            "OpenSSH 9.9 Release Notes: https://www.openssh.com/txt/release-9.9",
        ],
    },
    Playbook {
        rule_id: "PQC-HOST-003",
        title: "X.509 Certificate Uses Quantum-Vulnerable Signature/Key",
        risk: "RSA and ECDSA X.509 certificates can be forged once a cryptanalytically relevant quantum computer exists.",
        summary: "Inventory certificate lifetimes and prepare PKI migration to NIST FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA).",
        steps: &[
            "1. Shorten certificate validity periods and automate rotation (ACME).",
            "2. For internal PKIs, evaluate OpenSSL 3.5+ or EJBCA/step-ca with ML-DSA-65 / ML-DSA-87.",
        ],
        agent_guardrails: &[
            "Do not replace public-facing TLS certificates with self-signed or unaccepted ML-DSA certs—browsers and clients will reject them until trusted by CAs.",
            "Verify every client trusting an internal CA supports ML-DSA before switching the CA.",
        ],
        agent_verify: &[
            "Certificate chain still validates with `openssl verify` and all dependent services start cleanly.",
        ],
        references: &[
            "NIST FIPS 204 (ML-DSA): https://csrc.nist.gov/pubs/fips/204/final",
            "NIST FIPS 205 (SLH-DSA): https://csrc.nist.gov/pubs/fips/205/final",
        ],
    },
    Playbook {
        rule_id: "PQC-CODE-001",
        title: "Quantum-Vulnerable Cryptographic Primitive in Source Code",
        risk: "Direct use of RSA, ECDSA, ECDH, Ed25519, SHA-1, or AES-128 in application code creates long-term PQC migration debt.",
        summary: "Migrate to crypto-agile abstractions and NIST PQC primitives (ML-KEM, ML-DSA, AES-256-GCM, SHA-384/512).",
        steps: &[
            "1. Rust: adopt `ml-kem`, `ml-dsa`, `slh-dsa` (RustCrypto) or `aws-lc-rs` / `oqs`.",
            "2. Go: upgrade to Go >= 1.24 (`crypto/mlkem`, TLS X25519MLKEM768 enabled by default).",
            "3. Python / JS: use `liboqs-python` / `@noble/post-quantum` and upgrade TLS runtimes.",
            "4. Replace AES-128 with AES-256-GCM and SHA-1/MD5 with SHA-384 or SHA-512.",
        ],
        agent_guardrails: &[
            "Check whether each match is a real security primitive or a non-security/test/legacy-protocol use (e.g., cache key or external API contract) before changing it.",
            "Do not break persisted ciphertexts, signatures, or wire formats—introduce algorithm versioning or dual-read migration if data is already stored.",
            "Run the project's full test suite before and after your changes.",
        ],
        agent_verify: &[
            "The project compiles cleanly with no new warnings.",
            "All existing unit and integration tests pass.",
            "`pqc scan code .` no longer flags the migrated lines.",
        ],
        references: &[
            "NIST Post-Quantum Cryptography: https://csrc.nist.gov/projects/post-quantum-cryptography",
        ],
    },
    Playbook {
        rule_id: "PQC-CODE-002",
        title: "Classical-Only Cryptographic Dependency Detected",
        risk: "Third-party libraries pinned to classical-only cryptography prevent transparent PQC upgrades.",
        summary: "Upgrade cryptographic dependencies to PQC-capable versions or add hybrid PQC crates/packages.",
        steps: &[
            "1. Rust: upgrade `rustls` to >= 0.23 with `aws-lc-rs`; add `ml-kem` / `ml-dsa` for direct crypto.",
            "2. Node.js: upgrade to Node >= 22 with OpenSSL 3.5+ or add `@noble/post-quantum`.",
            "3. Python: upgrade `cryptography` and OpenSSL runtime.",
        ],
        agent_guardrails: &[
            "Check direct vs. transitive dependencies before removing a package so you do not break downstream callers.",
            "Upgrade one cryptographic dependency at a time and run tests after each change.",
        ],
        agent_verify: &[
            "Lockfile updates cleanly and project builds without errors.",
            "All tests pass.",
        ],
        references: &[
            "NIST FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final",
        ],
    },
    Playbook {
        rule_id: "PQC-BIN-001",
        title: "Compiled Binary Links Classical Crypto Symbols or OIDs",
        risk: "Compiled executables/libraries without source-level PQC migration will continue using quantum-vulnerable algorithms.",
        summary: "Rebuild binary against PQC-capable crypto libraries (OpenSSL 3.5+, BoringSSL, aws-lc, wolfSSL with ML-KEM).",
        steps: &[
            "1. Identify the linked crypto library (e.g. `otool -L` on macOS, `ldd` on Linux).",
            "2. Recompile against OpenSSL 3.5+, BoringSSL, or liboqs-enabled builds.",
        ],
        agent_guardrails: &[
            "Do not patch compiled binaries in place; update the build configuration / toolchain and rebuild from source.",
        ],
        agent_verify: &[
            "Rebuilt binary passes its test suite and links against the upgraded crypto library.",
        ],
        references: &[
            "NSA CNSA 2.0: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/",
        ],
    },
    Playbook {
        rule_id: "PQC-EMB-001",
        title: "Embedded Firmware or MCU SDK Uses Quantum-Vulnerable Crypto",
        risk: "Long-lived IoT/OT devices and microcontrollers are high-risk targets because field firmware updates are infrequent.",
        summary: "Enable constrained-device PQC (ML-KEM-512/768, LMS/XMSS firmware signing) in wolfSSL/mbedTLS/ESP-IDF/Zephyr.",
        steps: &[
            "1. wolfSSL: enable `#define WOLFSSL_HAVE_MLKEM` and `#define HAVE_LMS` (or `--enable-mlkem --enable-lms`).",
            "2. Firmware signing (CNSA 2.0): migrate bootloaders (MCUboot) to stateful hash-based signatures (LMS / XMSS) which have tiny verification code and low RAM usage.",
            "3. TLS on MCUs: evaluate ML-KEM-512/768 hybrid key exchange and ensure AES-256-GCM + SHA-384.",
        ],
        agent_guardrails: &[
            "Check target MCU flash and RAM budgets before enabling ML-KEM or ML-DSA—constrained MCUs may require ML-KEM-512 or LMS/XMSS for bootloader verification.",
            "Never disable signature verification or secure boot while migrating firmware signing.",
            "Verify the SDK version supports the flag before adding it to `sdkconfig`, `mbedtls_config.h`, or `user_settings.h`.",
        ],
        agent_verify: &[
            "Firmware builds cleanly for the target MCU and fits within flash/RAM limits.",
            "Bootloader verification and TLS handshake tests pass on target or emulator.",
        ],
        references: &[
            "NSA CNSA 2.0 Firmware Signing (LMS/XMSS): https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF",
            "wolfSSL PQC Support: https://www.wolfssl.com/docs/wolfssl-manual/",
        ],
    },
];

pub fn get_playbook(rule_id: &str) -> Option<&'static Playbook> {
    PLAYBOOKS
        .iter()
        .find(|p| p.rule_id.eq_ignore_ascii_case(rule_id))
}

pub fn summary_for(rule_id: &str) -> String {
    get_playbook(rule_id)
        .map(|p| p.summary.to_string())
        .unwrap_or_else(|| "Consult NIST FIPS 203/204/205 and NSA CNSA 2.0 for PQC migration.".to_string())
}
