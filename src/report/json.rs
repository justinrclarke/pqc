use anyhow::Result;

use crate::model::ScanReport;

pub fn render(report: &ScanReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}
