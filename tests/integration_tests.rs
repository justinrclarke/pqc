use pqc::cli::OutputFormat;
use pqc::model::{QuantumStatus, ScanReport, Severity};
use pqc::policy::{classify_algorithm, is_pqc_ssh_kex, tls_group_name};
use pqc::report;
use pqc::scanners::{code, embedded, host, network};
use std::fs;
use tempfile::tempdir;

#[test]
fn test_policy_classification() {
    assert_eq!(
        classify_algorithm("X25519MLKEM768").status,
        QuantumStatus::HybridTransition
    );
    assert_eq!(
        classify_algorithm("ML-DSA-65").status,
        QuantumStatus::QuantumSafe
    );
    assert_eq!(
        classify_algorithm("RSA-2048").status,
        QuantumStatus::QuantumVulnerable
    );
    assert_eq!(
        classify_algorithm("AES-128-GCM").status,
        QuantumStatus::WeakSymmetric
    );
    assert_eq!(classify_algorithm("SHA-1").severity, Severity::Critical);
    assert_eq!(
        classify_algorithm("AES-256-GCM").status,
        QuantumStatus::QuantumSafe
    );
    assert!(is_pqc_ssh_kex("mlkem768x25519-sha256"));
    assert!(!is_pqc_ssh_kex("curve25519-sha256"));
    assert_eq!(tls_group_name(0x11EC), ("X25519MLKEM768", true));
    assert_eq!(tls_group_name(0x001D), ("X25519", false));
}

#[test]
fn test_ssh_kexinit_parsing() {
    let mut payload = vec![20u8]; // SSH_MSG_KEXINIT
    payload.extend_from_slice(&[0u8; 16]); // cookie
    for list in [
        "mlkem768x25519-sha256,curve25519-sha256",
        "ssh-ed25519,rsa-sha2-512",
        "aes256-gcm@openssh.com",
    ] {
        payload.extend_from_slice(&(list.len() as u32).to_be_bytes());
        payload.extend_from_slice(list.as_bytes());
    }

    let parsed = network::parse_ssh_kexinit(&payload).expect("valid kexinit");
    assert_eq!(parsed.kex_algorithms[0], "mlkem768x25519-sha256");
    assert!(parsed.kex_algorithms.iter().any(|k| is_pqc_ssh_kex(k)));
}

#[test]
fn test_tls_client_hello_and_server_hello_hrr() {
    let ch = network::build_tls13_pqc_client_hello("example.com");
    assert_eq!(ch[0], 0x16); // Handshake record
    assert_eq!(ch[5], 0x01); // ClientHello

    // Construct a mock HelloRetryRequest selecting X25519MLKEM768 (0x11EC)
    let mut sh = Vec::new();
    sh.extend_from_slice(&[0x03, 0x03]); // legacy_version
    sh.extend_from_slice(&[
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8,
        0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8,
        0x33, 0x9C,
    ]); // HRR random
    sh.push(0x00); // session_id_len
    sh.extend_from_slice(&[0x13, 0x02]); // TLS_AES_256_GCM_SHA384
    sh.push(0x00); // compression
    // Extensions: supported_versions (6 bytes) + key_share (6 bytes) = 12 bytes
    sh.extend_from_slice(&12u16.to_be_bytes());
    sh.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]); // TLS 1.3
    sh.extend_from_slice(&[0x00, 0x33, 0x00, 0x02, 0x11, 0xEC]); // X25519MLKEM768

    let res = network::parse_server_hello(&sh).expect("valid HRR");
    assert!(res.is_tls13);
    assert!(res.is_hrr);
    assert_eq!(res.selected_group, Some(0x11EC));
}

#[test]
fn test_host_ssh_config_scanner() {
    let dir = tempdir().unwrap();
    let cfg = dir.path().join("sshd_config");
    fs::write(
        &cfg,
        "# Test sshd_config\nKexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n",
    )
    .unwrap();

    let mut findings = Vec::new();
    host::scan_ssh_config(&cfg, &mut findings);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "PQC-HOST-002");
    assert_eq!(findings[0].severity, Severity::High);
}

#[test]
fn test_code_and_embedded_scanners_and_reports() {
    let dir = tempdir().unwrap();

    // Source file with classical RSA and SHA-1
    fs::write(
        dir.path().join("crypto.rs"),
        "let key = RsaPrivateKey::new(&mut rng, 2048);\nlet h = Sha1::new();\n",
    )
    .unwrap();

    // Lockfile with classical crate
    fs::write(
        dir.path().join("Cargo.lock"),
        "[[package]]\nname = \"rsa\"\nversion = \"0.9.6\"\n",
    )
    .unwrap();

    // MCU config with mbedTLS RSA + wolfSSL ML-KEM
    fs::write(
        dir.path().join("mbedtls_config.h"),
        "#define MBEDTLS_RSA_C\n#define WOLFSSL_HAVE_MLKEM\n",
    )
    .unwrap();

    // Mock firmware binary containing DER RSA OID and mbed TLS string
    let mut fw = b"FIRMWARE_HEADER mbed TLS 3.6.0 ".to_vec();
    fw.extend_from_slice(&[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]);
    fs::write(dir.path().join("app.bin"), &fw).unwrap();

    let mut findings = code::scan_code(dir.path());
    findings.extend(embedded::scan_embedded(dir.path()));

    assert!(findings.iter().any(|f| f.rule_id == "PQC-CODE-001"));
    assert!(findings.iter().any(|f| f.rule_id == "PQC-CODE-002"));
    assert!(findings.iter().any(|f| f.rule_id == "PQC-EMB-001"));

    let scan_report = ScanReport::from_findings(findings);
    let json_out = report::render(&scan_report, OutputFormat::Json).unwrap();
    assert!(json_out.contains("\"pqc_readiness_score\""));

    let sarif_out = report::render(&scan_report, OutputFormat::Sarif).unwrap();
    assert!(sarif_out.contains("\"version\": \"2.1.0\""));
    assert!(sarif_out.contains("PQC-EMB-001"));
}

#[test]
fn test_ssh_key_vulnerability_has_actionable_severity() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("id_ed25519.pub"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI test@example\n",
    )
    .unwrap();

    let mut findings = Vec::new();
    host::scan_ssh_keys_dir(dir.path(), &mut findings);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "PQC-HOST-002");
    assert_eq!(findings[0].quantum_status, QuantumStatus::QuantumVulnerable);
    assert_eq!(findings[0].severity, Severity::Medium);
}

#[test]
fn test_terminal_report_includes_fix_steps_for_vulnerable_findings() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("id_ed25519.pub"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI test@example\n",
    )
    .unwrap();
    let mut findings = Vec::new();
    host::scan_ssh_keys_dir(dir.path(), &mut findings);
    let report_data = ScanReport::from_findings(findings);

    let text = report::terminal::strip_ansi(&report::render(&report_data, OutputFormat::Terminal).unwrap());
    assert!(text.contains("How to fix"));
    assert!(text.contains("ssh-keygen"));
    assert!(text.contains("Next steps"));
    assert!(text.contains("pqc explain PQC-HOST-002"));
}

#[test]
fn test_ai_prompt_format_includes_guardrails_and_verification() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("id_ed25519.pub"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI test@example\n",
    )
    .unwrap();
    let mut findings = Vec::new();
    host::scan_ssh_keys_dir(dir.path(), &mut findings);
    let report_data = ScanReport::from_findings(findings);

    let prompt = report::render(&report_data, OutputFormat::Prompt).unwrap();
    assert!(prompt.contains("Global Safety Rules"));
    assert!(prompt.contains("PQC-HOST-002"));
    assert!(prompt.contains("Do NOT break anything"));
    assert!(prompt.contains("Verification checklist"));
}
