use ignore::WalkBuilder;
use std::fs;
use std::path::Path;

use crate::model::{Finding, Location, QuantumStatus, Severity, TargetKind};
use crate::remediation;

struct FirmwareOid {
    name: &'static str,
    oid_str: &'static str,
    der_bytes: &'static [u8],
    severity: Severity,
}

const FIRMWARE_OIDS: &[FirmwareOid] = &[
    FirmwareOid {
        name: "RSA (rsaEncryption)",
        oid_str: "1.2.840.113549.1.1.1",
        der_bytes: &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01],
        severity: Severity::High,
    },
    FirmwareOid {
        name: "sha256WithRSAEncryption",
        oid_str: "1.2.840.113549.1.1.11",
        der_bytes: &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B],
        severity: Severity::High,
    },
    FirmwareOid {
        name: "EC Public Key (id-ecPublicKey)",
        oid_str: "1.2.840.10045.2.1",
        der_bytes: &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01],
        severity: Severity::High,
    },
    FirmwareOid {
        name: "NIST P-256 (prime256v1)",
        oid_str: "1.2.840.10045.3.1.7",
        der_bytes: &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
        severity: Severity::High,
    },
    FirmwareOid {
        name: "ecdsa-with-SHA256",
        oid_str: "1.2.840.10045.4.3.2",
        der_bytes: &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
        severity: Severity::High,
    },
];

const EMBEDDED_LIB_STRINGS: &[(&str, &str)] = &[
    ("mbed TLS", "mbedTLS"),
    ("mbedtls_", "mbedTLS"),
    ("wolfSSL", "wolfSSL"),
    ("TinyCrypt", "TinyCrypt"),
    ("uECC_sign", "micro-ecc"),
];

const MCU_CLASSICAL_FLAGS: &[(&str, &str, Severity)] = &[
    ("MBEDTLS_RSA_C", "mbedTLS RSA enabled", Severity::High),
    ("MBEDTLS_ECDSA_C", "mbedTLS ECDSA enabled", Severity::High),
    ("MBEDTLS_ECDH_C", "mbedTLS ECDH enabled", Severity::High),
    ("CONFIG_MBEDTLS_RSA_C=y", "ESP-IDF/Zephyr RSA enabled", Severity::High),
    ("CONFIG_MBEDTLS_ECDSA_C=y", "ESP-IDF/Zephyr ECDSA enabled", Severity::High),
    ("CONFIG_BOOT_SIGNATURE_TYPE_RSA=y", "MCUboot RSA firmware signing", Severity::High),
    ("CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256=y", "MCUboot ECDSA-P256 firmware signing", Severity::High),
    ("MBEDTLS_SHA1_C", "mbedTLS SHA-1 enabled", Severity::Critical),
    ("MBEDTLS_MD5_C", "mbedTLS MD5 enabled", Severity::Critical),
];

const MCU_PQC_FLAGS: &[(&str, &str)] = &[
    ("WOLFSSL_HAVE_MLKEM", "wolfSSL ML-KEM"),
    ("WOLFSSL_HAVE_KYBER", "wolfSSL Kyber/ML-KEM"),
    ("HAVE_LMS", "LMS stateful hash-based signing"),
    ("HAVE_XMSS", "XMSS stateful hash-based signing"),
];

pub fn scan_embedded(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    if root.is_file() {
        scan_embedded_file(root, &mut findings);
        return findings;
    }

    for entry in WalkBuilder::new(root).build().flatten() {
        let path = entry.path();
        if path.is_file() {
            scan_embedded_file(path, &mut findings);
        }
    }
    findings
}

fn scan_embedded_file(path: &Path, findings: &mut Vec<Finding>) {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    // 1. MCU SDK configuration files
    if matches!(
        file_name,
        "sdkconfig" | "mbedtls_config.h" | "user_settings.h" | "prj.conf"
    ) || file_name.ends_with("mbedtls_config.h")
    {
        scan_mcu_config(path, findings);
        return;
    }

    // 2. Firmware binaries (.elf, .bin, .hex)
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if matches!(ext.as_str(), "elf" | "bin" | "hex") {
        if let Ok(bytes) = fs::read(path) {
            scan_firmware_bytes(path, &bytes, findings);
        }
    }
}

pub fn scan_mcu_config(path: &Path, findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#') && !trimmed.starts_with("#define")
        {
            continue;
        }

        for (flag, desc, sev) in MCU_CLASSICAL_FLAGS {
            if trimmed.contains(flag) {
                findings.push(Finding {
                    rule_id: "PQC-EMB-001".to_string(),
                    title: format!("MCU SDK config enables classical crypto ({})", desc),
                    severity: *sev,
                    quantum_status: if *sev == Severity::Critical {
                        QuantumStatus::WeakSymmetric
                    } else {
                        QuantumStatus::QuantumVulnerable
                    },
                    target_kind: TargetKind::Embedded,
                    algorithm: (*flag).to_string(),
                    location: Location::new(path.display().to_string()).with_line(idx + 1),
                    evidence: trimmed.to_string(),
                    remediation_summary: remediation::summary_for("PQC-EMB-001"),
                });
            }
        }

        for (flag, desc) in MCU_PQC_FLAGS {
            if trimmed.contains(flag) {
                findings.push(Finding {
                    rule_id: "PQC-EMB-001".to_string(),
                    title: format!("MCU SDK config enables PQC ({})", desc),
                    severity: Severity::Info,
                    quantum_status: QuantumStatus::QuantumSafe,
                    target_kind: TargetKind::Embedded,
                    algorithm: (*desc).to_string(),
                    location: Location::new(path.display().to_string()).with_line(idx + 1),
                    evidence: trimmed.to_string(),
                    remediation_summary: "PQC primitive enabled for embedded target.".to_string(),
                });
            }
        }
    }
}

pub fn scan_firmware_bytes(path: &Path, bytes: &[u8], findings: &mut Vec<Finding>) {
    for oid in FIRMWARE_OIDS {
        if contains_subslice(bytes, oid.der_bytes) {
            findings.push(Finding {
                rule_id: "PQC-EMB-001".to_string(),
                title: format!("Firmware image contains classical crypto OID ({})", oid.name),
                severity: oid.severity,
                quantum_status: QuantumStatus::QuantumVulnerable,
                target_kind: TargetKind::Embedded,
                algorithm: oid.name.to_string(),
                location: Location::new(path.display().to_string()),
                evidence: format!("Found DER-encoded OID {} in firmware binary", oid.oid_str),
                remediation_summary: remediation::summary_for("PQC-EMB-001"),
            });
        }
    }

    for (needle, lib_name) in EMBEDDED_LIB_STRINGS {
        if contains_subslice(bytes, needle.as_bytes()) {
            findings.push(Finding {
                rule_id: "PQC-EMB-001".to_string(),
                title: format!("Firmware image embeds {} crypto library", lib_name),
                severity: Severity::Info,
                quantum_status: QuantumStatus::QuantumVulnerable,
                target_kind: TargetKind::Embedded,
                algorithm: (*lib_name).to_string(),
                location: Location::new(path.display().to_string()),
                evidence: format!("Matched embedded library marker `{}`", needle),
                remediation_summary: remediation::summary_for("PQC-EMB-001"),
            });
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
