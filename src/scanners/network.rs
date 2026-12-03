use anyhow::{anyhow, Result};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::model::{Finding, Location, QuantumStatus, Severity, TargetKind};
use crate::policy::{is_pqc_ssh_kex, tls_group_name};
use crate::remediation;

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeProtocol {
    Ssh,
    Tls,
}

#[derive(Debug, Clone)]
pub struct NetworkTarget {
    pub protocol: ProbeProtocol,
    pub host: String,
    pub port: u16,
    pub raw: String,
}

pub fn parse_target(raw: &str) -> Result<NetworkTarget> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("ssh://") {
        let (host, port) = split_host_port(rest, 22)?;
        return Ok(NetworkTarget {
            protocol: ProbeProtocol::Ssh,
            host,
            port,
            raw: trimmed.to_string(),
        });
    }
    if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("tls://"))
    {
        let host_port = rest.split('/').next().unwrap_or(rest);
        let (host, port) = split_host_port(host_port, 443)?;
        return Ok(NetworkTarget {
            protocol: ProbeProtocol::Tls,
            host,
            port,
            raw: trimmed.to_string(),
        });
    }

    let (host, port) = split_host_port(trimmed, 443)?;
    let protocol = if port == 22 {
        ProbeProtocol::Ssh
    } else {
        ProbeProtocol::Tls
    };
    Ok(NetworkTarget {
        protocol,
        host,
        port,
        raw: trimmed.to_string(),
    })
}

fn split_host_port(s: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some((host, port_str)) = s.rsplit_once(':') {
        if !host.is_empty() && !port_str.is_empty() && !port_str.contains(']') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| anyhow!("Invalid port in target '{}'", s))?;
            return Ok((host.trim_matches(['[', ']']).to_string(), port));
        }
    }
    Ok((s.trim_matches(['[', ']']).to_string(), default_port))
}

pub async fn scan_targets(targets: &[String], timeout_secs: u64) -> Vec<Finding> {
    let mut findings = Vec::new();
    let dur = Duration::from_secs(timeout_secs);

    for raw in targets {
        match parse_target(raw) {
            Ok(target) => {
                let res = match target.protocol {
                    ProbeProtocol::Ssh => probe_ssh(&target, dur).await,
                    ProbeProtocol::Tls => probe_tls(&target, dur).await,
                };
                match res {
                    Ok(mut f) => findings.append(&mut f),
                    Err(err) => {
                        findings.push(Finding {
                            rule_id: "PQC-NET-ERR".to_string(),
                            title: format!("Failed to probe {}", target.raw),
                            severity: Severity::Info,
                            quantum_status: QuantumStatus::QuantumVulnerable,
                            target_kind: match target.protocol {
                                ProbeProtocol::Ssh => TargetKind::NetworkSsh,
                                ProbeProtocol::Tls => TargetKind::NetworkTls,
                            },
                            algorithm: "unreachable".to_string(),
                            location: Location::new(target.raw.clone()),
                            evidence: err.to_string(),
                            remediation_summary:
                                "Verify host reachability, firewall rules, and port.".to_string(),
                        });
                    }
                }
            }
            Err(err) => {
                findings.push(Finding {
                    rule_id: "PQC-NET-ERR".to_string(),
                    title: format!("Invalid network target '{}'", raw),
                    severity: Severity::Info,
                    quantum_status: QuantumStatus::QuantumVulnerable,
                    target_kind: TargetKind::NetworkTls,
                    algorithm: "invalid-target".to_string(),
                    location: Location::new(raw.clone()),
                    evidence: err.to_string(),
                    remediation_summary:
                        "Use format ssh://host:22, https://host:443, or host:port.".to_string(),
                });
            }
        }
    }

    findings
}

#[derive(Debug, Clone)]
pub struct SshKexInit {
    pub kex_algorithms: Vec<String>,
    pub server_host_key_algorithms: Vec<String>,
    pub encryption_c2s: Vec<String>,
}

/// Parse an SSH_MSG_KEXINIT payload (starting at message type byte 20).
pub fn parse_ssh_kexinit(payload: &[u8]) -> Result<SshKexInit> {
    if payload.len() < 17 || payload[0] != 20 {
        return Err(anyhow!("Not an SSH_MSG_KEXINIT packet"));
    }
    let mut offset = 17; // 1 byte msg type + 16 bytes cookie
    let kex_algorithms = read_ssh_name_list(payload, &mut offset)?;
    let server_host_key_algorithms = read_ssh_name_list(payload, &mut offset)?;
    let encryption_c2s = read_ssh_name_list(payload, &mut offset)?;
    Ok(SshKexInit {
        kex_algorithms,
        server_host_key_algorithms,
        encryption_c2s,
    })
}

fn read_ssh_name_list(buf: &[u8], offset: &mut usize) -> Result<Vec<String>> {
    if *offset + 4 > buf.len() {
        return Err(anyhow!("Truncated SSH name-list length"));
    }
    let len = u32::from_be_bytes([
        buf[*offset],
        buf[*offset + 1],
        buf[*offset + 2],
        buf[*offset + 3],
    ]) as usize;
    *offset += 4;
    if *offset + len > buf.len() {
        return Err(anyhow!("Truncated SSH name-list data"));
    }
    let s = std::str::from_utf8(&buf[*offset..*offset + len])?;
    *offset += len;
    Ok(s.split(',')
        .filter(|x| !x.is_empty())
        .map(|x| x.to_string())
        .collect())
}

async fn probe_ssh(target: &NetworkTarget, dur: Duration) -> Result<Vec<Finding>> {
    let addr = format!("{}:{}", target.host, target.port);
    let stream = timeout(dur, TcpStream::connect(&addr)).await??;
    let mut reader = BufReader::new(stream);

    // Read server banner (skipping any pre-banner lines per RFC 4253)
    let mut banner = String::new();
    for _ in 0..10 {
        banner.clear();
        let n = timeout(dur, reader.read_line(&mut banner)).await??;
        if n == 0 {
            return Err(anyhow!("Connection closed before SSH banner"));
        }
        if banner.starts_with("SSH-") {
            break;
        }
    }
    let banner = banner.trim().to_string();
    if !banner.starts_with("SSH-") {
        return Err(anyhow!("Invalid SSH banner: {}", banner));
    }

    // Send client banner
    reader
        .get_mut()
        .write_all(b"SSH-2.0-pqc_audit_0.1\r\n")
        .await?;

    // Read first SSH binary packet (server's SSH_MSG_KEXINIT)
    let mut len_buf = [0u8; 4];
    timeout(dur, reader.read_exact(&mut len_buf)).await??;
    let packet_len = u32::from_be_bytes(len_buf) as usize;
    if !(2..=65536).contains(&packet_len) {
        return Err(anyhow!("Unexpected SSH packet length: {}", packet_len));
    }

    let mut packet = vec![0u8; packet_len];
    timeout(dur, reader.read_exact(&mut packet)).await??;
    let pad_len = packet[0] as usize;
    if 1 + pad_len > packet.len() {
        return Err(anyhow!("Invalid SSH padding length"));
    }
    let payload = &packet[1..packet.len() - pad_len];
    let kex = parse_ssh_kexinit(payload)?;

    let pqc_kex: Vec<&String> = kex
        .kex_algorithms
        .iter()
        .filter(|k| is_pqc_ssh_kex(k))
        .collect();

    let mut findings = Vec::new();
    if pqc_kex.is_empty() {
        findings.push(Finding {
            rule_id: "PQC-SSH-001".to_string(),
            title: "SSH server does not advertise post-quantum key exchange".to_string(),
            severity: Severity::High,
            quantum_status: QuantumStatus::QuantumVulnerable,
            target_kind: TargetKind::NetworkSsh,
            algorithm: kex
                .kex_algorithms
                .first()
                .cloned()
                .unwrap_or_else(|| "unknown".to_string()),
            location: Location::new(addr).with_detail(banner),
            evidence: format!(
                "Offered KEX: [{}]; Host keys: [{}]",
                kex.kex_algorithms.join(", "),
                kex.server_host_key_algorithms.join(", ")
            ),
            remediation_summary: remediation::summary_for("PQC-SSH-001"),
        });
    } else {
        let pqc_list: Vec<&str> = pqc_kex.iter().map(|s| s.as_str()).collect();
        findings.push(Finding {
            rule_id: "PQC-SSH-002".to_string(),
            title: "SSH server supports hybrid post-quantum key exchange".to_string(),
            severity: Severity::Info,
            quantum_status: QuantumStatus::HybridTransition,
            target_kind: TargetKind::NetworkSsh,
            algorithm: pqc_list.join(", "),
            location: Location::new(addr).with_detail(banner),
            evidence: format!("PQC KEX algorithms offered: [{}]", pqc_list.join(", ")),
            remediation_summary: remediation::summary_for("PQC-SSH-002"),
        });
    }

    Ok(findings)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsProbeResult {
    pub is_tls13: bool,
    pub is_hrr: bool,
    pub selected_group: Option<u16>,
}

/// Build a minimal TLS 1.3 ClientHello advertising hybrid PQC named groups.
pub fn build_tls13_pqc_client_hello(sni: &str) -> Vec<u8> {
    let mut body = Vec::new();
    // legacy_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte random
    body.extend_from_slice(&[0x42u8; 32]);
    // legacy_session_id (0 bytes)
    body.push(0x00);

    // cipher_suites (TLS 1.3 + TLS 1.2 fallback)
    let suites: &[u16] = &[0x1302, 0x1301, 0x1303, 0xC02F, 0xC030];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }

    // legacy_compression_methods (null)
    body.extend_from_slice(&[0x01, 0x00]);

    // Extensions
    let mut exts = Vec::new();

    // 1. SNI (0x0000)
    if !sni.is_empty() && sni.parse::<std::net::IpAddr>().is_err() {
        let sni_bytes = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + sni_bytes.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);
        push_extension(&mut exts, 0x0000, &sni_ext);
    }

    // 2. supported_versions (0x002B): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    push_extension(&mut exts, 0x002B, &[0x04, 0x03, 0x04, 0x03, 0x03]);

    // 3. supported_groups (0x000A): X25519MLKEM768, SecP256r1MLKEM768, X25519Kyber768Draft00, X25519, secp256r1
    let groups: &[u16] = &[0x11EC, 0x11EB, 0x6399, 0x001D, 0x0017];
    let mut grp_ext = Vec::new();
    grp_ext.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        grp_ext.extend_from_slice(&g.to_be_bytes());
    }
    push_extension(&mut exts, 0x000A, &grp_ext);

    // 4. signature_algorithms (0x000D)
    let sigalgs: &[u16] = &[0x0403, 0x0804, 0x0807, 0x0503, 0x0401];
    let mut sig_ext = Vec::new();
    sig_ext.extend_from_slice(&((sigalgs.len() * 2) as u16).to_be_bytes());
    for sa in sigalgs {
        sig_ext.extend_from_slice(&sa.to_be_bytes());
    }
    push_extension(&mut exts, 0x000D, &sig_ext);

    // 5. key_share (0x0033): send an X25519 key share so PQC-capable servers respond with HRR for 0x11EC
    let mut ks_ext = Vec::new();
    let entry_len = (2 + 2 + 32) as u16;
    ks_ext.extend_from_slice(&entry_len.to_be_bytes());
    ks_ext.extend_from_slice(&0x001Du16.to_be_bytes()); // X25519
    ks_ext.extend_from_slice(&32u16.to_be_bytes());
    ks_ext.extend_from_slice(&[0x09u8; 32]);
    push_extension(&mut exts, 0x0033, &ks_ext);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header: ClientHello (0x01) + 3-byte length
    let mut hs = Vec::new();
    hs.push(0x01);
    let body_len = body.len();
    hs.push(((body_len >> 16) & 0xFF) as u8);
    hs.push(((body_len >> 8) & 0xFF) as u8);
    hs.push((body_len & 0xFF) as u8);
    hs.extend_from_slice(&body);

    // TLS Record header: Handshake (0x16), legacy TLS 1.0 (0x0301), 2-byte length
    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn push_extension(buf: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    buf.extend_from_slice(&ext_type.to_be_bytes());
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
}

/// Parse a TLS Handshake ServerHello / HelloRetryRequest message body (starting after the 4-byte handshake header).
pub fn parse_server_hello(body: &[u8]) -> Result<TlsProbeResult> {
    if body.len() < 38 {
        return Err(anyhow!("ServerHello too short"));
    }
    let is_hrr = body[2..34] == HRR_RANDOM;
    let session_id_len = body[34] as usize;
    let mut offset = 35 + session_id_len;
    if offset + 3 > body.len() {
        return Err(anyhow!("Truncated ServerHello after session_id"));
    }
    // cipher_suite (2) + compression (1)
    offset += 3;

    let mut is_tls13 = false;
    let mut selected_group = None;

    if offset + 2 <= body.len() {
        let exts_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
        offset += 2;
        let end = (offset + exts_len).min(body.len());
        while offset + 4 <= end {
            let ext_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
            let ext_len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
            offset += 4;
            if offset + ext_len > end {
                break;
            }
            let ext_data = &body[offset..offset + ext_len];
            match ext_type {
                0x002B if ext_data.len() == 2 => {
                    let ver = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                    if ver == 0x0304 {
                        is_tls13 = true;
                    }
                }
                0x0033 if ext_data.len() >= 2 => {
                    selected_group = Some(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                }
                _ => {}
            }
            offset += ext_len;
        }
    }

    Ok(TlsProbeResult {
        is_tls13,
        is_hrr,
        selected_group,
    })
}

async fn probe_tls(target: &NetworkTarget, dur: Duration) -> Result<Vec<Finding>> {
    let addr = format!("{}:{}", target.host, target.port);
    let mut stream = timeout(dur, TcpStream::connect(&addr)).await??;

    let client_hello = build_tls13_pqc_client_hello(&target.host);
    timeout(dur, stream.write_all(&client_hello)).await??;

    // Read TLS record header
    let mut rec_hdr = [0u8; 5];
    timeout(dur, stream.read_exact(&mut rec_hdr)).await??;
    if rec_hdr[0] != 0x16 {
        return Err(anyhow!(
            "Expected TLS Handshake record (0x16), got 0x{:02X}",
            rec_hdr[0]
        ));
    }
    let rec_len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
    let mut rec_body = vec![0u8; rec_len];
    timeout(dur, stream.read_exact(&mut rec_body)).await??;

    if rec_body.len() < 4 || rec_body[0] != 0x02 {
        return Err(anyhow!("Expected ServerHello (0x02)"));
    }
    let hs_len =
        ((rec_body[1] as usize) << 16) | ((rec_body[2] as usize) << 8) | (rec_body[3] as usize);
    let sh_body = &rec_body[4..rec_body.len().min(4 + hs_len)];
    let res = parse_server_hello(sh_body)?;

    let mut findings = Vec::new();
    match res.selected_group {
        Some(gid) => {
            let (name, is_pqc) = tls_group_name(gid);
            if is_pqc {
                findings.push(Finding {
                    rule_id: "PQC-TLS-002".to_string(),
                    title: format!("TLS endpoint supports hybrid PQC key exchange ({})", name),
                    severity: Severity::Info,
                    quantum_status: QuantumStatus::HybridTransition,
                    target_kind: TargetKind::NetworkTls,
                    algorithm: name.to_string(),
                    location: Location::new(addr),
                    evidence: format!(
                        "TLS 1.3 {} selected group 0x{:04X} ({})",
                        if res.is_hrr {
                            "HelloRetryRequest"
                        } else {
                            "ServerHello"
                        },
                        gid,
                        name
                    ),
                    remediation_summary: remediation::summary_for("PQC-TLS-002"),
                });
            } else {
                findings.push(Finding {
                    rule_id: "PQC-TLS-001".to_string(),
                    title: "TLS endpoint negotiated classical key exchange (no PQC)".to_string(),
                    severity: Severity::High,
                    quantum_status: QuantumStatus::QuantumVulnerable,
                    target_kind: TargetKind::NetworkTls,
                    algorithm: name.to_string(),
                    location: Location::new(addr),
                    evidence: format!(
                        "TLS 1.3 ServerHello fell back to classical group 0x{:04X} ({}) despite client offering X25519MLKEM768",
                        gid, name
                    ),
                    remediation_summary: remediation::summary_for("PQC-TLS-001"),
                });
            }
        }
        None => {
            findings.push(Finding {
                rule_id: "PQC-TLS-001".to_string(),
                title: "TLS endpoint did not negotiate TLS 1.3 PQC key exchange".to_string(),
                severity: Severity::High,
                quantum_status: QuantumStatus::QuantumVulnerable,
                target_kind: TargetKind::NetworkTls,
                algorithm: if res.is_tls13 {
                    "TLS 1.3 (unknown group)".to_string()
                } else {
                    "TLS <= 1.2 (classical)".to_string()
                },
                location: Location::new(addr),
                evidence: "ServerHello did not include a TLS 1.3 PQC key_share extension."
                    .to_string(),
                remediation_summary: remediation::summary_for("PQC-TLS-001"),
            });
        }
    }

    Ok(findings)
}
