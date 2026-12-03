use regex::Regex;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use x509_parser::prelude::*;

use crate::model::{Finding, Location, QuantumStatus, Severity, TargetKind};
use crate::policy::{classify_algorithm, is_pqc_ssh_kex};
use crate::remediation;

pub fn scan_host(extra_cert_paths: &[PathBuf]) -> Vec<Finding> {
    let mut findings = Vec::new();

    check_openssh_version(&mut findings);
    check_openssl_version(&mut findings);

    if let Some(home) = std::env::var_os("HOME") {
        let ssh_dir = PathBuf::from(home).join(".ssh");
        if ssh_dir.is_dir() {
            let cfg = ssh_dir.join("config");
            if cfg.is_file() {
                scan_ssh_config(&cfg, &mut findings);
            }
            scan_ssh_keys_dir(&ssh_dir, &mut findings);
        }
    }

    let sshd_cfg = Path::new("/etc/ssh/sshd_config");
    if sshd_cfg.is_file() {
        scan_ssh_config(sshd_cfg, &mut findings);
    }

    for p in extra_cert_paths {
        scan_cert_path(p, &mut findings);
    }

    findings
}

fn check_openssh_version(findings: &mut Vec<Finding>) {
    let Ok(out) = Command::new("ssh").arg("-V").output() else {
        return;
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .trim()
    .to_string();

    let re = Regex::new(r"OpenSSH_(\d+)\.(\d+)").unwrap();
    if let Some(caps) = re.captures(&text) {
        let major: u32 = caps[1].parse().unwrap_or(0);
        let minor: u32 = caps[2].parse().unwrap_or(0);
        if (major, minor) < (9, 9) {
            findings.push(Finding {
                rule_id: "PQC-HOST-001".to_string(),
                title: format!(
                    "Local OpenSSH {}.{} lacks default FIPS 203 ML-KEM support",
                    major, minor
                ),
                severity: if (major, minor) < (9, 0) {
                    Severity::High
                } else {
                    Severity::Medium
                },
                quantum_status: if (major, minor) < (9, 0) {
                    QuantumStatus::QuantumVulnerable
                } else {
                    QuantumStatus::HybridTransition
                },
                target_kind: TargetKind::Host,
                algorithm: format!("OpenSSH {}.{}", major, minor),
                location: Location::new("ssh -V"),
                evidence: text,
                remediation_summary: remediation::summary_for("PQC-HOST-001"),
            });
        } else {
            findings.push(Finding {
                rule_id: "PQC-HOST-001".to_string(),
                title: format!(
                    "Local OpenSSH {}.{} supports hybrid ML-KEM key exchange",
                    major, minor
                ),
                severity: Severity::Info,
                quantum_status: QuantumStatus::HybridTransition,
                target_kind: TargetKind::Host,
                algorithm: "mlkem768x25519-sha256".to_string(),
                location: Location::new("ssh -V"),
                evidence: text,
                remediation_summary: "OpenSSH >= 9.9 supports mlkem768x25519-sha256 by default."
                    .to_string(),
            });
        }
    }
}

fn check_openssl_version(findings: &mut Vec<Finding>) {
    let Ok(out) = Command::new("openssl").arg("version").output() else {
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let re = Regex::new(r"OpenSSL\s+(\d+)\.(\d+)").unwrap();
    if let Some(caps) = re.captures(&text) {
        let major: u32 = caps[1].parse().unwrap_or(0);
        let minor: u32 = caps[2].parse().unwrap_or(0);
        if (major, minor) < (3, 5) {
            findings.push(Finding {
                rule_id: "PQC-HOST-001".to_string(),
                title: format!(
                    "Local OpenSSL {}.{} lacks native ML-KEM / ML-DSA support",
                    major, minor
                ),
                severity: Severity::Medium,
                quantum_status: QuantumStatus::QuantumVulnerable,
                target_kind: TargetKind::Host,
                algorithm: format!("OpenSSL {}.{}", major, minor),
                location: Location::new("openssl version"),
                evidence: text,
                remediation_summary: remediation::summary_for("PQC-HOST-001"),
            });
        } else {
            findings.push(Finding {
                rule_id: "PQC-HOST-001".to_string(),
                title: format!("Local OpenSSL {}.{} supports native PQC", major, minor),
                severity: Severity::Info,
                quantum_status: QuantumStatus::QuantumSafe,
                target_kind: TargetKind::Host,
                algorithm: format!("OpenSSL {}.{}", major, minor),
                location: Location::new("openssl version"),
                evidence: text,
                remediation_summary: "OpenSSL >= 3.5 includes native ML-KEM and ML-DSA support."
                    .to_string(),
            });
        }
    } else if text.contains("LibreSSL") {
        findings.push(Finding {
            rule_id: "PQC-HOST-001".to_string(),
            title: "System TLS library is LibreSSL (verify PQC support)".to_string(),
            severity: Severity::Medium,
            quantum_status: QuantumStatus::QuantumVulnerable,
            target_kind: TargetKind::Host,
            algorithm: "LibreSSL".to_string(),
            location: Location::new("openssl version"),
            evidence: text,
            remediation_summary: remediation::summary_for("PQC-HOST-001"),
        });
    }
}

pub fn scan_ssh_config(path: &Path, findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("kexalgorithms") {
            let algos_str = trimmed
                .split_whitespace()
                .skip(1)
                .collect::<Vec<_>>()
                .join(" ");
            let has_pqc = algos_str
                .split(',')
                .any(|a| is_pqc_ssh_kex(a.trim_start_matches(['+', '-', '^'])));
            if !has_pqc {
                findings.push(Finding {
                    rule_id: "PQC-HOST-002".to_string(),
                    title: "SSH config overrides KexAlgorithms without post-quantum KEX"
                        .to_string(),
                    severity: Severity::High,
                    quantum_status: QuantumStatus::QuantumVulnerable,
                    target_kind: TargetKind::Host,
                    algorithm: algos_str.clone(),
                    location: Location::new(path.display().to_string()).with_line(idx + 1),
                    evidence: trimmed.to_string(),
                    remediation_summary: remediation::summary_for("PQC-HOST-002"),
                });
            }
        }
    }
}

pub fn scan_ssh_keys_dir(ssh_dir: &Path, findings: &mut Vec<Finding>) {
    let Ok(entries) = fs::read_dir(ssh_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("pub") {
            if let Ok(content) = fs::read_to_string(&path) {
                if let Some(key_type) = content.split_whitespace().next() {
                    let assessment = classify_algorithm(key_type);
                    if assessment.status != QuantumStatus::QuantumSafe
                        && assessment.status != QuantumStatus::HybridTransition
                    {
                        findings.push(Finding {
                            rule_id: "PQC-HOST-002".to_string(),
                            title: format!("SSH public key uses quantum-vulnerable {}", key_type),
                            // DSA is also classically broken; RSA, ECDSA, and Ed25519 are
                            // quantum-vulnerable but still acceptable for auth today.
                            severity: if key_type.contains("dss") {
                                Severity::High
                            } else {
                                Severity::Medium
                            },
                            quantum_status: assessment.status,
                            target_kind: TargetKind::Host,
                            algorithm: key_type.to_string(),
                            location: Location::new(path.display().to_string()),
                            evidence: format!("Key type: {}", key_type),
                            remediation_summary: remediation::summary_for("PQC-HOST-002"),
                        });
                    }
                }
            }
        }
    }
}

pub fn scan_cert_path(path: &Path, findings: &mut Vec<Finding>) {
    if path.is_file() {
        scan_pem_file(path, findings);
    } else if path.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() {
                    if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                        if matches!(ext, "pem" | "crt" | "cer") {
                            scan_pem_file(&p, findings);
                        }
                    }
                }
            }
        }
    }
}

pub fn scan_pem_file(path: &Path, findings: &mut Vec<Finding>) {
    let Ok(data) = fs::read(path) else {
        return;
    };
    let Ok(pems) = ::pem::parse_many(&data) else {
        return;
    };

    for p in pems {
        if p.tag() != "CERTIFICATE" {
            continue;
        }
        if let Ok((_, cert)) = X509Certificate::from_der(p.contents()) {
            let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
            let alg_name = oid_to_friendly_name(&sig_oid);
            let assessment = classify_algorithm(&alg_name);
            if assessment.status != QuantumStatus::QuantumSafe
                && assessment.status != QuantumStatus::HybridTransition
            {
                findings.push(Finding {
                    rule_id: "PQC-HOST-003".to_string(),
                    title: format!("X.509 certificate uses quantum-vulnerable {}", alg_name),
                    severity: Severity::Medium,
                    quantum_status: assessment.status,
                    target_kind: TargetKind::Host,
                    algorithm: alg_name.clone(),
                    location: Location::new(path.display().to_string())
                        .with_detail(cert.subject().to_string()),
                    evidence: format!("Signature OID: {} ({})", sig_oid, alg_name),
                    remediation_summary: remediation::summary_for("PQC-HOST-003"),
                });
            }
        }
    }
}

fn oid_to_friendly_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption".to_string(),
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".to_string(),
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44".to_string(),
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65".to_string(),
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87".to_string(),
        other => other.to_string(),
    }
}
