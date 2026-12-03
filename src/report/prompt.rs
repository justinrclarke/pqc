use crate::model::{Finding, QuantumStatus, ScanReport};
use crate::remediation::{get_playbook, Playbook};

/// Render a self-contained, copy-pasteable prompt for an AI coding/ops agent.
/// Written to be clear, unambiguous, and safe for both smaller and frontier models.
pub fn render(report: &ScanReport) -> String {
    let actionable: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| {
            matches!(
                f.quantum_status,
                QuantumStatus::QuantumVulnerable | QuantumStatus::WeakSymmetric
            )
        })
        .collect();

    if actionable.is_empty() {
        return "No actionable post-quantum cryptography findings were detected. No changes are needed.\n".to_string();
    }

    let mut out = String::new();
    out.push_str("# Task: Remediate Post-Quantum Cryptography (PQC) Audit Findings\n\n");
    out.push_str(
        "You are assisting with a post-quantum cryptography (PQC) remediation. \
         Fix the findings listed below carefully and incrementally **without breaking existing functionality, \
         connectivity, or builds**.\n\n",
    );

    out.push_str("## Global Safety Rules (Follow Strictly)\n");
    out.push_str("1. **Inspect before editing**: Read the affected files/configs and check installed tool/library versions before making any change.\n");
    out.push_str("2. **Preserve compatibility**: Prefer hybrid PQC (e.g., `X25519MLKEM768`, `mlkem768x25519-sha256`) with classical fallbacks rather than removing classical support abruptly.\n");
    out.push_str("3. **Make minimal, reversible edits**: Back up configs or keep changes small and easy to revert.\n");
    out.push_str("4. **Do not guess unsupported options**: If a tool, OS, or dependency version does not support a PQC algorithm yet, stop and explain what needs to be upgraded first instead of writing an invalid config.\n");
    out.push_str("5. **Verify after every change**: Run the verification commands listed under each finding and confirm everything still works.\n\n");

    out.push_str("## Findings to Fix\n");

    let mut groups: Vec<(&str, Vec<&Finding>)> = Vec::new();
    for &f in &actionable {
        if let Some(pos) = groups.iter().position(|(id, _)| *id == f.rule_id.as_str()) {
            groups[pos].1.push(f);
        } else {
            groups.push((f.rule_id.as_str(), vec![f]));
        }
    }

    for (idx, (rule_id, findings)) in groups.iter().enumerate() {
        let playbook = get_playbook(rule_id);
        let title = playbook
            .map(|p| p.title)
            .unwrap_or_else(|| findings[0].title.as_str());

        out.push_str(&format!("\n### {}. [{}] {}\n\n", idx + 1, rule_id, title));

        out.push_str("**Affected items:**\n");
        for f in findings {
            let loc = match f.location.line {
                Some(line) => format!("{}:{}", f.location.target, line),
                None => f.location.target.clone(),
            };
            out.push_str(&format!(
                "- `{}` — algorithm: `{}` (severity: {}, evidence: {})\n",
                loc, f.algorithm, f.severity, f.evidence
            ));
        }

        if let Some(p) = playbook {
            out.push_str(&format!("\n**Problem:** {}\n", p.risk));
            out.push_str(&format!("\n**Goal:** {}\n", p.summary));

            out.push_str("\n**Step-by-step instructions:**\n");
            for step in p.steps {
                out.push_str(&format!("{}\n", step));
            }

            if !p.agent_guardrails.is_empty() {
                out.push_str("\n**Do NOT break anything (guardrails):**\n");
                for g in p.agent_guardrails {
                    out.push_str(&format!("- {}\n", g));
                }
            }

            if !p.agent_verify.is_empty() {
                out.push_str("\n**Verification checklist:**\n");
                for v in p.agent_verify {
                    out.push_str(&format!("- [ ] {}\n", v));
                }
            }
        } else {
            out.push_str(&format!(
                "\n**Goal:** {}\n",
                findings[0].remediation_summary
            ));
        }
    }

    out.push_str("\n## Final Check\n");
    out.push_str("- [ ] Re-run `pqc` on the same target to confirm the findings are resolved or documented.\n");
    out.push_str("- [ ] Summarize what you changed, what you verified, and any items that require a future upstream upgrade.\n");

    out
}

/// Render a standalone AI agent prompt for a single rule (`pqc explain <rule-id> --ai-prompt`).
pub fn render_playbook_prompt(p: &Playbook) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Task: Fix [{}] {}\n\n", p.rule_id, p.title));
    out.push_str(&format!("**Problem:** {}\n\n", p.risk));
    out.push_str(&format!("**Goal:** {}\n\n", p.summary));

    out.push_str("## Step-by-step instructions\n");
    for step in p.steps {
        out.push_str(&format!("{}\n", step));
    }

    if !p.agent_guardrails.is_empty() {
        out.push_str("\n## Safety guardrails (do not break anything)\n");
        for g in p.agent_guardrails {
            out.push_str(&format!("- {}\n", g));
        }
    }

    if !p.agent_verify.is_empty() {
        out.push_str("\n## Verification checklist\n");
        for v in p.agent_verify {
            out.push_str(&format!("- [ ] {}\n", v));
        }
    }

    out.push_str("\nIf a required tool or library version does not support PQC yet, do not apply an invalid config—report the current version and what needs to be upgraded first.\n");
    out
}
