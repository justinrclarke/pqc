pub mod json;
pub mod prompt;
pub mod sarif;
pub mod terminal;

use anyhow::Result;

use crate::cli::OutputFormat;
use crate::model::ScanReport;

pub fn render(report: &ScanReport, format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Terminal => Ok(terminal::render(report)),
        OutputFormat::Json => json::render(report),
        OutputFormat::Sarif => sarif::render(report),
        OutputFormat::Prompt => Ok(prompt::render(report)),
    }
}
