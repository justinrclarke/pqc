use anyhow::Result;
use clap::Parser;
use std::fs;
use std::process::ExitCode;

use pqc::cli::{Cli, Commands, ScanTarget};
use pqc::model::{ScanReport, Severity};
use pqc::remediation::{get_playbook, PLAYBOOKS};
use pqc::report;
use pqc::scanners::{code, embedded, host, network};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {:#}", err);
            ExitCode::from(2)
        }
    }
}

async fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Explain { rule_id } => {
            if rule_id.eq_ignore_ascii_case("list") {
                for p in PLAYBOOKS {
                    println!("{:<14} {}", p.rule_id, p.title);
                }
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(p) = get_playbook(&rule_id) {
                println!("Rule: {}\nTitle: {}\n\nRisk:\n  {}\n\nSummary:\n  {}\n\nRemediation Steps:", p.rule_id, p.title, p.risk, p.summary);
                for step in p.steps {
                    println!("  {}", step);
                }
                println!("\nReferences:");
                for r in p.references {
                    println!("  - {}", r);
                }
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!(
                    "Unknown rule '{}'. Run `pqc explain list` to see available rules.",
                    rule_id
                );
                Ok(ExitCode::from(1))
            }
        }
        Commands::Scan { target } => {
            let mut findings = Vec::new();
            match target {
                ScanTarget::Network { targets } => {
                    findings.extend(network::scan_targets(&targets, cli.timeout).await);
                }
                ScanTarget::Host { cert_paths } => {
                    findings.extend(host::scan_host(&cert_paths));
                }
                ScanTarget::Code { path } => {
                    findings.extend(code::scan_code(&path));
                }
                ScanTarget::Embedded { path } => {
                    findings.extend(embedded::scan_embedded(&path));
                }
                ScanTarget::All {
                    path,
                    network_targets,
                } => {
                    findings.extend(host::scan_host(&[]));
                    findings.extend(code::scan_code(&path));
                    findings.extend(embedded::scan_embedded(&path));
                    if !network_targets.is_empty() {
                        findings
                            .extend(network::scan_targets(&network_targets, cli.timeout).await);
                    }
                }
            }

            let scan_report = ScanReport::from_findings(findings);
            let rendered = report::render(&scan_report, cli.format)?;

            if let Some(out_path) = cli.output {
                fs::write(&out_path, rendered)?;
                eprintln!("Report written to {}", out_path.display());
            } else {
                println!("{}", rendered);
            }

            if let Some(threshold) = cli.fail_on {
                let sev: Severity = threshold.into();
                if scan_report.exceeds_severity(sev) {
                    return Ok(ExitCode::from(1));
                }
            }

            Ok(ExitCode::SUCCESS)
        }
    }
}
