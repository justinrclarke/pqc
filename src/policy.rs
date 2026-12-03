use crate::model::{QuantumStatus, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmAssessment {
    pub status: QuantumStatus,
    pub severity: Severity,
    pub recommendation: &'static str,
}

/// Classify a cryptographic algorithm or protocol primitive according to
/// NSA CNSA 2.0 and NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).
pub fn classify_algorithm(name: &str) -> AlgorithmAssessment {
    let lower = name.to_ascii_lowercase();

    // Pure PQC algorithms (NIST FIPS 203/204/205 & CNSA 2.0)
    if lower.contains("ml-kem")
        || lower.contains("mlkem")
        || lower.contains("ml-dsa")
        || lower.contains("mldsa")
        || lower.contains("slh-dsa")
        || lower.contains("slhdsa")
        || lower.contains("sphincs")
        || lower.contains("dilithium")
        || lower.contains("falcon")
        || lower.contains("lms")
        || lower.contains("xmss")
    {
        if lower.contains("x25519")
            || lower.contains("secp256")
            || lower.contains("p256")
            || lower.contains("secp384")
            || lower.contains("p384")
            || lower.contains("hybrid")
        {
            return AlgorithmAssessment {
                status: QuantumStatus::HybridTransition,
                severity: Severity::Info,
                recommendation: "Hybrid PQC enabled. Continue tracking NIST/CNSA 2.0 transition timelines.",
            };
        }
        return AlgorithmAssessment {
            status: QuantumStatus::QuantumSafe,
            severity: Severity::Info,
            recommendation: "Post-quantum algorithm detected.",
        };
    }

    // OpenSSH hybrid PQC key exchange (sntrup761x25519)
    if lower.contains("sntrup761") {
        return AlgorithmAssessment {
            status: QuantumStatus::HybridTransition,
            severity: Severity::Info,
            recommendation: "Hybrid NTRU Prime + X25519 detected. Prefer mlkem768x25519-sha256 (FIPS 203) when upgrading OpenSSH to >= 9.9.",
        };
    }

    // Legacy Kyber draft
    if lower.contains("kyber") {
        return AlgorithmAssessment {
            status: QuantumStatus::HybridTransition,
            severity: Severity::Medium,
            recommendation: "Draft Kyber detected. Upgrade to standardized FIPS 203 ML-KEM (e.g. X25519MLKEM768).",
        };
    }

    // Broken / severely weak primitives
    if lower.contains("md5")
        || lower.contains("sha1")
        || lower.contains("sha-1")
        || lower.contains("rc4")
        || lower.contains("3des")
        || lower.contains("des-ede")
        || lower == "des"
        || lower.contains("dsa") && !lower.contains("ecdsa") && !lower.contains("eddsa") && !lower.contains("ml-dsa") && !lower.contains("slh-dsa")
    {
        return AlgorithmAssessment {
            status: QuantumStatus::WeakSymmetric,
            severity: Severity::Critical,
            recommendation: "Cryptographically broken algorithm. Replace immediately with SHA-384/SHA-512, AES-256-GCM, or ML-DSA.",
        };
    }

    // Shor-vulnerable asymmetric cryptography (Harvest-Now-Decrypt-Later risk)
    if lower.contains("rsa")
        || lower.contains("ecdh")
        || lower.contains("ecdsa")
        || lower.contains("ed25519")
        || lower.contains("ed448")
        || lower.contains("x25519")
        || lower.contains("x448")
        || lower.contains("curve25519")
        || lower.contains("diffie-hellman")
        || lower.contains("secp256")
        || lower.contains("secp384")
        || lower.contains("secp521")
        || lower.contains("prime256v1")
        || lower.contains("p-256")
        || lower.contains("p-384")
    {
        return AlgorithmAssessment {
            status: QuantumStatus::QuantumVulnerable,
            severity: Severity::High,
            recommendation: "Vulnerable to Shor's algorithm. Migrate key exchange to ML-KEM hybrid (X25519MLKEM768 / mlkem768x25519-sha256) and signatures to ML-DSA / SLH-DSA.",
        };
    }

    // Grover-weakened symmetric (128-bit)
    if lower.contains("aes-128") || lower.contains("aes128") {
        return AlgorithmAssessment {
            status: QuantumStatus::WeakSymmetric,
            severity: Severity::Medium,
            recommendation: "AES-128 provides ~64-bit post-quantum security under Grover's algorithm. Upgrade to AES-256-GCM (CNSA 2.0).",
        };
    }

    // Quantum-resistant symmetric/hashes
    if lower.contains("aes-256")
        || lower.contains("aes256")
        || lower.contains("chacha20")
        || lower.contains("sha-384")
        || lower.contains("sha384")
        || lower.contains("sha-512")
        || lower.contains("sha512")
        || lower.contains("sha3-384")
        || lower.contains("sha3-512")
    {
        return AlgorithmAssessment {
            status: QuantumStatus::QuantumSafe,
            severity: Severity::Info,
            recommendation: "Meets CNSA 2.0 symmetric/hash strength requirements.",
        };
    }

    AlgorithmAssessment {
        status: QuantumStatus::QuantumVulnerable,
        severity: Severity::Medium,
        recommendation: "Unrecognized or classical algorithm; verify PQC compliance against NIST FIPS 203/204/205.",
    }
}

/// Returns true if an SSH KEX algorithm string is a hybrid PQC key exchange.
pub fn is_pqc_ssh_kex(kex: &str) -> bool {
    let lower = kex.to_ascii_lowercase();
    lower.contains("mlkem") || lower.contains("sntrup761")
}

/// Returns true if a TLS NamedGroup codepoint is a hybrid PQC key exchange group.
pub fn tls_group_name(group_id: u16) -> (&'static str, bool) {
    match group_id {
        0x11EC => ("X25519MLKEM768", true),
        0x11EB => ("SecP256r1MLKEM768", true),
        0x11ED => ("SecP384r1MLKEM1024", true),
        0x6399 => ("X25519Kyber768Draft00", true),
        0x001D => ("X25519", false),
        0x001E => ("X448", false),
        0x0017 => ("secp256r1 (P-256)", false),
        0x0018 => ("secp384r1 (P-384)", false),
        0x0019 => ("secp521r1 (P-521)", false),
        _ => ("unknown-group", false),
    }
}
