use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Info => write!(f, "INFO"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumStatus {
    /// Post-quantum safe (e.g. ML-KEM, ML-DSA, SLH-DSA, AES-256, SHA-384/512)
    QuantumSafe,
    /// Classical + PQC hybrid (recommended transition state)
    HybridTransition,
    /// Vulnerable to Shor's algorithm / Harvest-Now-Decrypt-Later (RSA, ECDSA, ECDH, Ed25519, DH)
    QuantumVulnerable,
    /// Weakened by Grover's algorithm or already broken (AES-128, 3DES, RC4, SHA-1, MD5)
    WeakSymmetric,
}

impl fmt::Display for QuantumStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QuantumStatus::QuantumSafe => write!(f, "QUANTUM-SAFE"),
            QuantumStatus::HybridTransition => write!(f, "HYBRID-PQC"),
            QuantumStatus::QuantumVulnerable => write!(f, "QUANTUM-VULNERABLE"),
            QuantumStatus::WeakSymmetric => write!(f, "WEAK-SYMMETRIC"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    NetworkSsh,
    NetworkTls,
    Host,
    Code,
    Binary,
    Embedded,
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetKind::NetworkSsh => write!(f, "network/ssh"),
            TargetKind::NetworkTls => write!(f, "network/tls"),
            TargetKind::Host => write!(f, "host"),
            TargetKind::Code => write!(f, "code"),
            TargetKind::Binary => write!(f, "binary"),
            TargetKind::Embedded => write!(f, "embedded"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Location {
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Location {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            line: None,
            detail: None,
        }
    }

    pub fn with_line(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub quantum_status: QuantumStatus,
    pub target_kind: TargetKind,
    pub algorithm: String,
    pub location: Location,
    pub evidence: String,
    pub remediation_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub info: usize,
    pub quantum_safe_or_hybrid: usize,
    pub quantum_vulnerable: usize,
    pub weak_symmetric: usize,
    /// 0-100 readiness score
    pub pqc_readiness_score: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub generated_at: DateTime<Utc>,
    pub summary: ScanSummary,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    pub fn from_findings(mut findings: Vec<Finding>) -> Self {
        findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.rule_id.cmp(&b.rule_id)));

        let mut critical = 0;
        let mut high = 0;
        let mut medium = 0;
        let mut info = 0;
        let mut quantum_safe_or_hybrid = 0;
        let mut quantum_vulnerable = 0;
        let mut weak_symmetric = 0;

        for f in &findings {
            match f.severity {
                Severity::Critical => critical += 1,
                Severity::High => high += 1,
                Severity::Medium => medium += 1,
                Severity::Info => info += 1,
            }
            match f.quantum_status {
                QuantumStatus::QuantumSafe | QuantumStatus::HybridTransition => {
                    quantum_safe_or_hybrid += 1
                }
                QuantumStatus::QuantumVulnerable => quantum_vulnerable += 1,
                QuantumStatus::WeakSymmetric => weak_symmetric += 1,
            }
        }

        let total_assessed = quantum_safe_or_hybrid + quantum_vulnerable + weak_symmetric;
        let score = if total_assessed == 0 {
            100
        } else {
            let penalty = (critical * 25 + high * 15 + medium * 7).min(100);
            let ratio_bonus = (quantum_safe_or_hybrid * 100) / total_assessed;
            let raw = 100usize.saturating_sub(penalty);
            ((raw + ratio_bonus) / 2).min(100) as u8
        };

        Self {
            tool: "pqc".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            generated_at: Utc::now(),
            summary: ScanSummary {
                total_findings: findings.len(),
                critical,
                high,
                medium,
                info,
                quantum_safe_or_hybrid,
                quantum_vulnerable,
                weak_symmetric,
                pqc_readiness_score: score,
            },
            findings,
        }
    }

    pub fn exceeds_severity(&self, threshold: Severity) -> bool {
        self.findings.iter().any(|f| f.severity >= threshold)
    }
}
