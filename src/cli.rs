use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

use crate::model::Severity;

#[derive(Debug, Parser)]
#[command(
    name = "pqc",
    version,
    about = "Post-Quantum Cryptography (PQC) audit CLI for networks, hosts, codebases, binaries, and microcontrollers",
    long_about = "Scans servers (SSH/TLS), local host configurations, source code, dependencies, compiled binaries, and embedded firmware/MCU SDKs for quantum-vulnerable cryptography, and provides actionable CNSA 2.0 / NIST FIPS 203-205 remediation playbooks."
)]
pub struct Cli {
    /// Output format
    #[arg(long, short = 'f', global = true, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Include a copy-pasteable AI agent prompt with step-by-step fix instructions and safety guardrails
    #[arg(long, global = true)]
    pub ai_prompt: bool,

    /// Write report to a file instead of stdout
    #[arg(long, short = 'o', global = true)]
    pub output: Option<PathBuf>,

    /// Exit with non-zero status if any finding meets or exceeds this severity
    #[arg(long, global = true, value_enum)]
    pub fail_on: Option<SeverityArg>,

    /// Network connection timeout in seconds
    #[arg(long, global = true, default_value_t = 5)]
    pub timeout: u64,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OutputFormat {
    Terminal,
    Json,
    Sarif,
    Prompt,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SeverityArg {
    Info,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Info => Severity::Info,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run PQC scans against one or more targets
    Scan {
        #[command(subcommand)]
        target: ScanTarget,
    },
    /// Show detailed remediation playbook and CNSA 2.0 / NIST references for a rule ID
    Explain {
        /// Rule ID (e.g. PQC-SSH-001, PQC-TLS-001, PQC-HOST-001, PQC-CODE-001, PQC-EMB-001) or "list"
        rule_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ScanTarget {
    /// Probe live network endpoints (SSH and TLS/HTTPS) for hybrid/PQC key exchange
    Network {
        /// Targets such as ssh://host:22, https://example.com:443, or host:port
        #[arg(required = true)]
        targets: Vec<String>,
    },
    /// Audit local machine OpenSSH/OpenSSL versions, SSH configs/keys, and X.509 certificates
    Host {
        /// Additional certificate directories or files to inspect
        #[arg(long = "cert-path")]
        cert_paths: Vec<PathBuf>,
    },
    /// Scan source code, dependency lockfiles, and compiled binaries (ELF/Mach-O/PE)
    Code {
        /// Directory or file path to scan
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Scan embedded firmware binaries (.elf/.bin/.hex) and MCU SDK configs (ESP-IDF, mbedTLS, wolfSSL, Zephyr)
    Embedded {
        /// Directory or firmware file path to scan
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Run host, code, embedded, and optional network scans in a single audit
    All {
        /// Optional path for code and embedded scans
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Optional network endpoints to probe
        #[arg(long = "network")]
        network_targets: Vec<String>,
    },
}
