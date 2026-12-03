use comfy_table::{presets::UTF8_FULL_CONDENSED, Cell, Color, ContentArrangement, Table};
use owo_colors::OwoColorize;

use crate::model::{QuantumStatus, ScanReport, Severity};

pub fn render(report: &ScanReport) -> String {
    let mut out = String::new();
    let s = &report.summary;

    out.push_str(&format!(
        "\n{}\n",
        "=== PQC Post-Quantum Cryptography Audit Report ===".bold()
    ));
    out.push_str(&format!(
        "Readiness Score: {}/100  |  Total: {}  |  Critical: {}  High: {}  Medium: {}  Info: {}\n",
        score_badge(s.pqc_readiness_score),
        s.total_findings,
        s.critical.red().bold(),
        s.high.yellow().bold(),
        s.medium.cyan(),
        s.info.green(),
    ));
    out.push_str(&format!(
        "Quantum-Safe/Hybrid: {}  |  Quantum-Vulnerable: {}  |  Weak Symmetric/Hash: {}\n\n",
        s.quantum_safe_or_hybrid.green(),
        s.quantum_vulnerable.red(),
        s.weak_symmetric.yellow()
    ));

    if report.findings.is_empty() {
        out.push_str("No findings reported.\n");
        return out;
    }

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["Severity", "Status", "Rule", "Target", "Algorithm", "Finding"]);

    for f in &report.findings {
        let sev_cell = match f.severity {
            Severity::Critical => Cell::new("CRITICAL").fg(Color::Red),
            Severity::High => Cell::new("HIGH").fg(Color::Yellow),
            Severity::Medium => Cell::new("MEDIUM").fg(Color::Cyan),
            Severity::Info => Cell::new("INFO").fg(Color::Green),
        };
        let status_cell = match f.quantum_status {
            QuantumStatus::QuantumSafe => Cell::new("QUANTUM-SAFE").fg(Color::Green),
            QuantumStatus::HybridTransition => Cell::new("HYBRID-PQC").fg(Color::Green),
            QuantumStatus::QuantumVulnerable => Cell::new("VULNERABLE").fg(Color::Red),
            QuantumStatus::WeakSymmetric => Cell::new("WEAK").fg(Color::Yellow),
        };
        let loc = match f.location.line {
            Some(line) => format!("{}:{}", f.location.target, line),
            None => f.location.target.clone(),
        };
        table.add_row(vec![
            sev_cell,
            status_cell,
            Cell::new(&f.rule_id),
            Cell::new(loc),
            Cell::new(&f.algorithm),
            Cell::new(&f.title),
        ]);
    }

    out.push_str(&table.to_string());
    out.push('\n');

    // Actionable remediation highlights for non-Info findings
    let actionable: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
        .collect();

    if !actionable.is_empty() {
        out.push_str(&format!("\n{}\n", "Actionable Remediations:".bold()));
        for f in actionable.iter().take(15) {
            out.push_str(&format!(
                "  [{}] {} ({})\n    Evidence: {}\n    Fix: {}\n    Run `pqc explain {}` for full playbook.\n\n",
                f.rule_id.yellow().bold(),
                f.title.bold(),
                f.location.target,
                f.evidence,
                f.remediation_summary.green(),
                f.rule_id
            ));
        }
        if actionable.len() > 15 {
            out.push_str(&format!(
                "  ... and {} more findings (use `--format json` or `--format sarif` for full export).\n",
                actionable.len() - 15
            ));
        }
    }

    out
}

fn score_badge(score: u8) -> String {
    if score >= 80 {
        format!("{}", score.green().bold())
    } else if score >= 50 {
        format!("{}", score.yellow().bold())
    } else {
        format!("{}", score.red().bold())
    }
}
