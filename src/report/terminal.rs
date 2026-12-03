use comfy_table::{presets::UTF8_FULL_CONDENSED, Cell, Color, ContentArrangement, Table};
use owo_colors::OwoColorize;

use crate::model::{Finding, QuantumStatus, ScanReport, Severity};
use crate::remediation::get_playbook;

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
        table.add_row(vec![
            sev_cell,
            status_cell,
            Cell::new(&f.rule_id),
            Cell::new(location_text(f)),
            Cell::new(&f.algorithm),
            Cell::new(&f.title),
        ]);
    }

    out.push_str(&table.to_string());
    out.push('\n');
    out.push_str(&render_guidance(report));
    out
}

/// Findings that need the user to change something.
fn is_actionable(f: &Finding) -> bool {
    matches!(
        f.quantum_status,
        QuantumStatus::QuantumVulnerable | QuantumStatus::WeakSymmetric
    )
}

/// Group findings by rule ID, preserving the (severity-sorted) order of first appearance.
fn group_by_rule(findings: &[Finding]) -> Vec<(&str, Vec<&Finding>)> {
    let mut groups: Vec<(&str, Vec<&Finding>)> = Vec::new();
    for f in findings {
        if let Some(pos) = groups.iter().position(|(id, _)| *id == f.rule_id.as_str()) {
            groups[pos].1.push(f);
        } else {
            groups.push((f.rule_id.as_str(), vec![f]));
        }
    }
    groups
}

fn render_guidance(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "\n{}\n",
        "=== Findings and how to fix them ===".bold()
    ));

    // (rule_id, number of actionable items, one-line fix) for the next-steps list
    let mut next_steps: Vec<(String, usize, String)> = Vec::new();

    for (rule_id, findings) in group_by_rule(&report.findings) {
        let actionable: Vec<&Finding> = findings
            .iter()
            .copied()
            .filter(|f| is_actionable(f))
            .collect();
        let playbook = get_playbook(rule_id);
        let title = playbook
            .map(|p| p.title.to_string())
            .unwrap_or_else(|| findings[0].title.clone());
        let heading_sev = findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(Severity::Info);

        let status = if actionable.is_empty() {
            "OK".green().bold().to_string()
        } else {
            "ACTION NEEDED".red().bold().to_string()
        };
        out.push_str(&format!(
            "\n{} {}  {}\n  Status: {}\n",
            severity_tag(heading_sev),
            rule_id.bold(),
            title.bold(),
            status
        ));

        for f in &findings {
            out.push_str(&format!(
                "  - {} {} ({})\n",
                status_label(f),
                location_text(f),
                f.algorithm
            ));
            if is_actionable(f) {
                out.push_str(&format!("      Evidence: {}\n", f.evidence));
            }
        }

        if actionable.is_empty() {
            out.push_str("  No action needed.\n");
            continue;
        }

        match playbook {
            Some(p) => {
                out.push_str(&format!("  Why it matters: {}\n", p.risk));
                out.push_str("  How to fix:\n");
                for step in p.steps {
                    for line in step.lines() {
                        out.push_str(&format!("      {}\n", line));
                    }
                }
                out.push_str(&format!(
                    "  Full playbook and references: pqc explain {}\n",
                    rule_id
                ));
                next_steps.push((
                    rule_id.to_string(),
                    actionable.len(),
                    p.summary.to_string(),
                ));
            }
            None => {
                let summary = actionable[0].remediation_summary.clone();
                out.push_str(&format!("  How to fix: {}\n", summary));
                next_steps.push((rule_id.to_string(), actionable.len(), summary));
            }
        }
    }

    out.push_str(&format!("\n{}\n", "=== Next steps ===".bold()));
    if next_steps.is_empty() {
        out.push_str(
            "Nothing needs action right now. Keep OpenSSH and OpenSSL updated and re-run this scan after upgrades.\n",
        );
    } else {
        for (i, (rule_id, count, summary)) in next_steps.iter().enumerate() {
            out.push_str(&format!(
                "{}. {} ({} item{}): {}\n",
                i + 1,
                rule_id.bold(),
                count,
                if *count == 1 { "" } else { "s" },
                summary
            ));
        }
    }

    out
}

fn location_text(f: &Finding) -> String {
    match f.location.line {
        Some(line) => format!("{}:{}", f.location.target, line),
        None => f.location.target.clone(),
    }
}

fn status_label(f: &Finding) -> String {
    match f.quantum_status {
        QuantumStatus::QuantumSafe => "OK".green().to_string(),
        QuantumStatus::HybridTransition => "OK (hybrid PQC)".green().to_string(),
        QuantumStatus::QuantumVulnerable => "VULNERABLE".red().bold().to_string(),
        QuantumStatus::WeakSymmetric => "WEAK".yellow().bold().to_string(),
    }
}

fn severity_tag(sev: Severity) -> String {
    let tag = format!("[{}]", sev);
    match sev {
        Severity::Critical => tag.red().bold().to_string(),
        Severity::High => tag.yellow().bold().to_string(),
        Severity::Medium => tag.cyan().to_string(),
        Severity::Info => tag.green().to_string(),
    }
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
