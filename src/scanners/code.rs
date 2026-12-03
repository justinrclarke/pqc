use goblin::Object;
use ignore::WalkBuilder;
use regex::Regex;
use std::fs;
use std::path::Path;

use crate::model::{Finding, Location, QuantumStatus, Severity, TargetKind};
use crate::remediation;

struct CodePattern {
    name: &'static str,
    regex: &'static str,
    status: QuantumStatus,
    severity: Severity,
}

const SOURCE_PATTERNS: &[CodePattern] = &[
    CodePattern {
        name: "RSA",
        regex: r"(?i)\b(RsaPrivateKey|RsaPublicKey|rsa\.GenerateKey|RSA_generate_key|PKCS1v15|RSASSA|crypto\.generateKeyPairSync\(['\x22]rsa)\b",
        status: QuantumStatus::QuantumVulnerable,
        severity: Severity::High,
    },
    CodePattern {
        name: "ECDSA / ECDH",
        regex: r"(?i)\b(ecdsa\.GenerateKey|ECDSA_sign|ECDH_compute_key|SigningKey::random|p256::ecdsa|secp256k1|prime256v1)\b",
        status: QuantumStatus::QuantumVulnerable,
        severity: Severity::High,
    },
    CodePattern {
        name: "Ed25519",
        regex: r"(?i)\b(ed25519_dalek|ed25519\.GenerateKey|EVP_PKEY_ED25519)\b",
        status: QuantumStatus::QuantumVulnerable,
        severity: Severity::Medium,
    },
    CodePattern {
        name: "SHA-1 / MD5",
        regex: r"(?i)\b(Sha1::new|md5::compute|hashlib\.md5|hashlib\.sha1|crypto\.createHash\(['\x22](md5|sha1)['\x22]\)|SHA1_Init|MD5_Init)\b",
        status: QuantumStatus::WeakSymmetric,
        severity: Severity::Critical,
    },
    CodePattern {
        name: "AES-128",
        regex: r"(?i)\b(Aes128|AES_128|aes-128-gcm|aes-128-cbc)\b",
        status: QuantumStatus::WeakSymmetric,
        severity: Severity::Medium,
    },
];

const DEP_PACKAGES: &[(&str, &str, Severity)] = &[
    ("rsa", "Classical RSA crate (no PQC)", Severity::High),
    (
        "ed25519-dalek",
        "Classical Ed25519 crate (no PQC)",
        Severity::Medium,
    ),
    ("p256", "Classical NIST P-256 crate", Severity::Medium),
    ("secp256k1", "Classical secp256k1 crate", Severity::Medium),
    ("node-rsa", "Classical RSA npm package", Severity::High),
    (
        "pycryptodome",
        "Classical crypto Python package",
        Severity::Medium,
    ),
];

const BINARY_CRYPTO_SYMBOLS: &[(&str, &str, Severity, QuantumStatus)] = &[
    (
        "RSA_generate_key",
        "RSA",
        Severity::High,
        QuantumStatus::QuantumVulnerable,
    ),
    (
        "RSA_public_encrypt",
        "RSA",
        Severity::High,
        QuantumStatus::QuantumVulnerable,
    ),
    (
        "ECDSA_do_sign",
        "ECDSA",
        Severity::High,
        QuantumStatus::QuantumVulnerable,
    ),
    (
        "ECDH_compute_key",
        "ECDH",
        Severity::High,
        QuantumStatus::QuantumVulnerable,
    ),
    (
        "SHA1_Init",
        "SHA-1",
        Severity::Critical,
        QuantumStatus::WeakSymmetric,
    ),
    (
        "MD5_Init",
        "MD5",
        Severity::Critical,
        QuantumStatus::WeakSymmetric,
    ),
];

pub fn scan_code(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let compiled: Vec<(&CodePattern, Regex)> = SOURCE_PATTERNS
        .iter()
        .map(|p| (p, Regex::new(p.regex).unwrap()))
        .collect();

    if root.is_file() {
        scan_single_file(root, &compiled, &mut findings);
        return findings;
    }

    for entry in WalkBuilder::new(root).build().flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        scan_single_file(path, &compiled, &mut findings);
    }

    findings
}

fn scan_single_file(path: &Path, compiled: &[(&CodePattern, Regex)], findings: &mut Vec<Finding>) {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    // 1. Dependency manifests / lockfiles
    if matches!(
        file_name,
        "Cargo.lock" | "Cargo.toml" | "package-lock.json" | "package.json" | "go.mod" | "requirements.txt"
    ) {
        scan_dependency_file(path, findings);
        return;
    }

    // 2. Source code files
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if matches!(
        ext.as_str(),
        "rs" | "go" | "py" | "js" | "ts" | "tsx" | "jsx" | "c" | "h" | "cpp" | "cc" | "hpp" | "java"
    ) {
        scan_source_file(path, compiled, findings);
        return;
    }

    // 3. Compiled binaries (ELF, Mach-O, PE)
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() >= 64 && meta.len() <= 50 * 1024 * 1024 {
            if let Ok(bytes) = fs::read(path) {
                if is_executable_magic(&bytes) {
                    scan_binary_bytes(path, &bytes, findings);
                }
            }
        }
    }
}

fn is_executable_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    // ELF (\x7fELF), Mach-O (0xFEEDFACE/0xFEEDFACF/0xCEFAEDFE/0xCFFAEDFE/0xCAFEBABE), PE (MZ)
    bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"MZ")
        || matches!(
            &bytes[0..4],
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xCF, 0xFA, 0xED, 0xFE]
        )
}

fn scan_source_file(path: &Path, compiled: &[(&CodePattern, Regex)], findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    for (idx, line) in content.lines().enumerate() {
        for (pat, re) in compiled {
            if let Some(m) = re.find(line) {
                findings.push(Finding {
                    rule_id: "PQC-CODE-001".to_string(),
                    title: format!("Classical/weak crypto '{}' used in source code", pat.name),
                    severity: pat.severity,
                    quantum_status: pat.status,
                    target_kind: TargetKind::Code,
                    algorithm: pat.name.to_string(),
                    location: Location::new(path.display().to_string()).with_line(idx + 1),
                    evidence: format!("Matched `{}` in: {}", m.as_str(), line.trim()),
                    remediation_summary: remediation::summary_for("PQC-CODE-001"),
                });
            }
        }
    }
}

fn scan_dependency_file(path: &Path, findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    for (pkg, desc, sev) in DEP_PACKAGES {
        let needle_quoted = format!("\"{}\"", pkg);
        let needle_eq = format!("{} =", pkg);
        if content.contains(&needle_quoted) || content.contains(&needle_eq) {
            findings.push(Finding {
                rule_id: "PQC-CODE-002".to_string(),
                title: format!("Classical cryptographic dependency '{}'", pkg),
                severity: *sev,
                quantum_status: QuantumStatus::QuantumVulnerable,
                target_kind: TargetKind::Code,
                algorithm: (*pkg).to_string(),
                location: Location::new(path.display().to_string()),
                evidence: (*desc).to_string(),
                remediation_summary: remediation::summary_for("PQC-CODE-002"),
            });
        }
    }
}

pub fn scan_binary_bytes(path: &Path, bytes: &[u8], findings: &mut Vec<Finding>) {
    let mut symbols: Vec<String> = Vec::new();
    if let Ok(obj) = Object::parse(bytes) {
        match obj {
            Object::Elf(elf) => {
                for sym in elf.dynsyms.iter().chain(elf.syms.iter()) {
                    if let Some(name) = elf.dynstrtab.get_at(sym.st_name).or_else(|| elf.strtab.get_at(sym.st_name)) {
                        if !name.is_empty() {
                            symbols.push(name.to_string());
                        }
                    }
                }
            }
            Object::Mach(goblin::mach::Mach::Binary(macho)) => {
                if let Ok(imports) = macho.imports() {
                    for imp in imports {
                        symbols.push(imp.name.to_string());
                    }
                }
            }
            Object::PE(pe) => {
                for imp in pe.imports {
                    symbols.push(imp.name.to_string());
                }
            }
            _ => {}
        }
    }

    for (sym_needle, alg, sev, status) in BINARY_CRYPTO_SYMBOLS {
        if symbols.iter().any(|s| s.contains(sym_needle)) {
            findings.push(Finding {
                rule_id: "PQC-BIN-001".to_string(),
                title: format!("Compiled binary imports classical crypto symbol '{}'", sym_needle),
                severity: *sev,
                quantum_status: *status,
                target_kind: TargetKind::Binary,
                algorithm: (*alg).to_string(),
                location: Location::new(path.display().to_string()),
                evidence: format!("Symbol table contains `{}`", sym_needle),
                remediation_summary: remediation::summary_for("PQC-BIN-001"),
            });
        }
    }
}
