use anyhow::Result;
use serde_json::{json, Value};

use crate::model::{ScanReport, Severity};
use crate::remediation::PLAYBOOKS;

/// Render a SARIF 2.1.0 report compatible with GitHub Code Scanning and CI tools.
pub fn render(report: &ScanReport) -> Result<String> {
    let rules: Vec<Value> = PLAYBOOKS
        .iter()
        .map(|p| {
            json!({
                "id": p.rule_id,
                "name": p.title,
                "shortDescription": { "text": p.title },
                "fullDescription": { "text": p.risk },
                "help": {
                    "text": format!("{}\n\nSteps:\n{}", p.summary, p.steps.join("\n"))
                }
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Info => "note",
            };
            let mut region = json!({});
            if let Some(line) = f.location.line {
                region = json!({ "startLine": line });
            }
            json!({
                "ruleId": f.rule_id,
                "level": level,
                "message": {
                    "text": format!("{} | Evidence: {} | Fix: {}", f.title, f.evidence, f.remediation_summary)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.location.target },
                        "region": region
                    }
                }]
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pqc",
                    "version": report.version,
                    "informationUri": "https://csrc.nist.gov/projects/post-quantum-cryptography",
                    "rules": rules
                }
            },
            "results": results
        }]
    });

    Ok(serde_json::to_string_pretty(&sarif)?)
}
