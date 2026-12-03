use owo_colors::OwoColorize;

use crate::model::{Finding, QuantumStatus, ScanReport, Severity};
use crate::remediation::{get_playbook, Playbook};

const DEFAULT_WRAP_WIDTH: usize = 84;
const BAR_WIDTH: usize = 20;

pub fn render(report: &ScanReport) -> String {
    let mut out = String::new();
    let s = &report.summary;
    let width = target_width();

    // Header
    out.push('\n');
    out.push_str(&format!(
        "  {}  {}\n",
        "pqc".cyan().bold(),
        "Post-Quantum Cryptography Audit".bold()
    ));
    out.push_str(&format!("  {}\n", "─".repeat(width.saturating_sub(2)).dimmed()));

    // Readiness bar & summary
    out.push_str(&format!(
        "  {:<11} {}  {}\n",
        "Readiness".dimmed(),
        readiness_bar(s.pqc_readiness_score),
        score_text(s.pqc_readiness_score)
    ));
    out.push_str(&format!(
        "  {:<11} {} passed {} {} vulnerable {} {} weak\n",
        "Findings".dimmed(),
        s.quantum_safe_or_hybrid.green().bold(),
        "·".dimmed(),
        if s.quantum_vulnerable > 0 {
            format!("{}", s.quantum_vulnerable.red().bold())
        } else {
            format!("{}", s.quantum_vulnerable.dimmed())
        },
        "·".dimmed(),
        if s.weak_symmetric > 0 {
            format!("{}", s.weak_symmetric.yellow().bold())
        } else {
            format!("{}", s.weak_symmetric.dimmed())
        },
    ));
    out.push_str(&format!(
        "  {:<11} {} critical {} {} high {} {} medium {} {} info\n",
        "Severity".dimmed(),
        severity_count(s.critical, Severity::Critical),
        "·".dimmed(),
        severity_count(s.high, Severity::High),
        "·".dimmed(),
        severity_count(s.medium, Severity::Medium),
        "·".dimmed(),
        severity_count(s.info, Severity::Info),
    ));

    if report.findings.is_empty() {
        out.push_str(&format!("\n  {}\n", "No findings reported.".dimmed()));
        return out;
    }

    let actionable: Vec<&Finding> = report.findings.iter().filter(|f| is_actionable(f)).collect();
    let passed: Vec<&Finding> = report.findings.iter().filter(|f| !is_actionable(f)).collect();

    let mut next_steps: Vec<(String, usize, String)> = Vec::new();

    // Action Needed section
    if !actionable.is_empty() {
        out.push_str(&format!(
            "\n  {} {}\n",
            "ACTION NEEDED".red().bold(),
            format!("({})", actionable.len()).dimmed()
        ));

        for (rule_id, findings) in group_by_rule(&actionable) {
            let playbook = get_playbook(rule_id);
            let title = playbook
                .map(|p| p.title)
                .unwrap_or_else(|| findings[0].title.as_str());
            let max_sev = findings
                .iter()
                .map(|f| f.severity)
                .max()
                .unwrap_or(Severity::Info);

            out.push('\n');
            out.push_str(&format!(
                "  {}  {}  {}\n",
                severity_badge(max_sev),
                rule_id.bold(),
                title.bold()
            ));

            let bar = "│".dimmed().to_string();
            let card_text_width = width.saturating_sub(10).max(48);

            // Affected items (aligned columns)
            out.push_str(&format!("  {}\n", bar));
            out.push_str(&format!("  {}  {}\n", bar, "Affected".bold()));

            let loc_col = findings
                .iter()
                .map(|f| shorten_home(&location_text(f)).len())
                .max()
                .unwrap_or(16)
                .min(44);

            for f in &findings {
                let loc = shorten_home(&location_text(f));
                let icon = match f.quantum_status {
                    QuantumStatus::WeakSymmetric => "!".yellow().bold().to_string(),
                    _ => "✗".red().bold().to_string(),
                };
                out.push_str(&format!(
                    "  {}    {}  {:<width$}  {}\n",
                    bar,
                    icon,
                    loc,
                    f.algorithm.dimmed(),
                    width = loc_col
                ));
            }

            // Why & How to fix
            match playbook {
                Some(p) => {
                    out.push_str(&format!("  {}\n", bar));
                    out.push_str(&format!("  {}  {}\n", bar, "Why".bold()));
                    for line in wrap_text(p.risk, card_text_width) {
                        out.push_str(&format!("  {}    {}\n", bar, line));
                    }

                    out.push_str(&format!("  {}\n", bar));
                    out.push_str(&format!("  {}  {}\n", bar, "How to fix".bold()));
                    for step in p.steps {
                        render_step(&mut out, &bar, step, card_text_width);
                    }

                    out.push_str(&format!("  {}\n", bar));
                    out.push_str(&format!(
                        "  {} {}\n",
                        "└─".dimmed(),
                        format!(
                            "Playbook: pqc explain {}  ·  AI prompt: pqc explain {} --ai-prompt",
                            rule_id, rule_id
                        )
                        .dimmed()
                    ));

                    next_steps.push((
                        rule_id.to_string(),
                        findings.len(),
                        p.summary.to_string(),
                    ));
                }
                None => {
                    let summary = findings[0].remediation_summary.clone();
                    out.push_str(&format!("  {}\n", bar));
                    out.push_str(&format!("  {}  {}\n", bar, "How to fix".bold()));
                    for line in wrap_text(&summary, card_text_width) {
                        out.push_str(&format!("  {}    {}\n", bar, line));
                    }
                    out.push_str(&format!("  {}\n", "└─".dimmed()));
                    next_steps.push((rule_id.to_string(), findings.len(), summary));
                }
            }
        }
    }

    // Passed section (compact, calm)
    if !passed.is_empty() {
        out.push_str(&format!(
            "\n  {} {}\n\n",
            "PASSED".green().bold(),
            format!("({})", passed.len()).dimmed()
        ));

        let loc_col = passed
            .iter()
            .map(|f| shorten_home(&location_text(f)).len())
            .max()
            .unwrap_or(12)
            .min(32);
        let alg_col = passed
            .iter()
            .map(|f| f.algorithm.len())
            .max()
            .unwrap_or(12)
            .min(26);

        for f in &passed {
            let loc = shorten_home(&location_text(f));
            out.push_str(&format!(
                "    {}  {:<loc_w$}  {:<alg_w$}  {}\n",
                "✓".green().bold(),
                loc.bold(),
                f.algorithm.cyan(),
                f.title.dimmed(),
                loc_w = loc_col,
                alg_w = alg_col
            ));
        }
    }

    // Next steps summary
    out.push_str(&format!("\n  {}\n", "─".repeat(width.saturating_sub(2)).dimmed()));
    if next_steps.is_empty() {
        out.push_str(&format!(
            "  {}  All checked components are quantum-safe or hybrid PQC.\n",
            "Next steps".green().bold()
        ));
    } else {
        out.push_str(&format!("  {}\n", "Next steps".bold()));
        let wrap_w = width.saturating_sub(8).max(48);
        for (i, (rule_id, count, summary)) in next_steps.iter().enumerate() {
            let count_label = if *count == 1 {
                "1 item".to_string()
            } else {
                format!("{} items", count)
            };
            let prefix = format!(
                "  {}. {} ({}): ",
                i + 1,
                rule_id.bold(),
                count_label.dimmed()
            );
            let first_w = wrap_w
                .saturating_sub(rule_id.len() + count_label.len() + 8)
                .max(32);
            let wrapped = wrap_text_first_rest(summary, first_w, wrap_w);
            if let Some((first, rest)) = wrapped.split_first() {
                out.push_str(&format!("{}{}\n", prefix, first));
                for line in rest {
                    out.push_str(&format!("     {}\n", line));
                }
            }
        }
        out.push_str(&format!(
            "\n  {}\n    {}\n",
            "Tip: re-run with --format prompt for a copy-pasteable AI agent fix prompt:"
                .dimmed(),
            suggested_prompt_command().cyan()
        ));
    }

    out
}

pub fn render_playbook(p: &Playbook) -> String {
    let mut out = String::new();
    let width = target_width();
    let text_w = width.saturating_sub(6).max(48);

    out.push('\n');
    out.push_str(&format!("  {}  {}\n", p.rule_id.cyan().bold(), p.title.bold()));
    out.push_str(&format!("  {}\n", "─".repeat(width.saturating_sub(2)).dimmed()));

    out.push_str(&format!("\n  {}\n", "Why it matters".bold()));
    for line in wrap_text(p.risk, text_w) {
        out.push_str(&format!("    {}\n", line));
    }

    out.push_str(&format!("\n  {}\n", "Summary".bold()));
    for line in wrap_text(p.summary, text_w) {
        out.push_str(&format!("    {}\n", line));
    }

    out.push_str(&format!("\n  {}\n", "How to fix".bold()));
    for step in p.steps {
        render_step(&mut out, "", step, text_w);
    }

    out.push_str(&format!("\n  {}\n", "References".bold()));
    for r in p.references {
        out.push_str(&format!("    {} {}\n", "•".dimmed(), r.cyan()));
    }
    out.push('\n');
    out
}

/// Remove ANSI escape codes (used when writing terminal reports to a file via `-o`).
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for ch in chars.by_ref() {
                if ('@'..='~').contains(&ch) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn render_step(out: &mut String, bar: &str, step: &str, width: usize) {
    let gutter = if bar.is_empty() {
        "    ".to_string()
    } else {
        format!("  {}    ", bar)
    };

    for (line_idx, raw_line) in step.lines().enumerate() {
        if line_idx > 0 && raw_line.starts_with("   ") {
            // Indented config/command line: preserve verbatim and highlight
            out.push_str(&format!("{}   {}\n", gutter, raw_line.trim().cyan()));
            continue;
        }

        // Preserve leading number like "1. " with hanging indent
        if line_idx == 0 {
            if let Some((num, rest)) = split_numbered_prefix(raw_line) {
                let wrap_w = width.saturating_sub(num.len() + 1).max(36);
                let wrapped = wrap_text(rest, wrap_w);
                for (w_idx, w_line) in wrapped.iter().enumerate() {
                    if w_idx == 0 {
                        out.push_str(&format!("{}{} {}\n", gutter, num.dimmed(), w_line));
                    } else {
                        out.push_str(&format!("{}{}{}\n", gutter, " ".repeat(num.len() + 1), w_line));
                    }
                }
                continue;
            }
        }

        for w_line in wrap_text(raw_line.trim(), width) {
            out.push_str(&format!("{}{}\n", gutter, w_line));
        }
    }
}

fn split_numbered_prefix(s: &str) -> Option<(&str, &str)> {
    let dot_idx = s.find(". ")?;
    let prefix = &s[..=dot_idx];
    if prefix[..dot_idx].chars().all(|c| c.is_ascii_digit()) && !prefix[..dot_idx].is_empty() {
        Some((prefix, &s[dot_idx + 2..]))
    } else {
        None
    }
}

fn wrap_text(text: &str, max_width: usize) -> Vec<String> {
    wrap_text_first_rest(text, max_width, max_width)
}

fn wrap_text_first_rest(text: &str, first_width: usize, rest_width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();

    for word in text.split_whitespace() {
        let limit = if lines.is_empty() {
            first_width
        } else {
            rest_width
        };
        if current.is_empty() {
            current.push_str(word);
        } else if current.len() + 1 + word.len() <= limit {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(current);
            current = word.to_string();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn target_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|w| w.clamp(68, 96))
        .unwrap_or(DEFAULT_WRAP_WIDTH)
}

fn is_actionable(f: &Finding) -> bool {
    matches!(
        f.quantum_status,
        QuantumStatus::QuantumVulnerable | QuantumStatus::WeakSymmetric
    )
}

fn group_by_rule<'a>(findings: &[&'a Finding]) -> Vec<(&'a str, Vec<&'a Finding>)> {
    let mut groups: Vec<(&'a str, Vec<&'a Finding>)> = Vec::new();
    for &f in findings {
        if let Some(pos) = groups.iter().position(|(id, _)| *id == f.rule_id.as_str()) {
            groups[pos].1.push(f);
        } else {
            groups.push((f.rule_id.as_str(), vec![f]));
        }
    }
    groups
}

fn location_text(f: &Finding) -> String {
    match f.location.line {
        Some(line) => format!("{}:{}", f.location.target, line),
        None => f.location.target.clone(),
    }
}

fn shorten_home(path: &str) -> String {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            if let Some(rest) = path.strip_prefix(&home) {
                if rest.is_empty() || rest.starts_with('/') {
                    return format!("~{}", rest);
                }
            }
        }
    }
    path.to_string()
}

fn readiness_bar(score: u8) -> String {
    let filled = ((score as usize) * BAR_WIDTH + 50) / 100;
    let empty = BAR_WIDTH.saturating_sub(filled);
    let filled_str = "█".repeat(filled);
    let empty_str = "░".repeat(empty);
    let colored_filled = if score >= 80 {
        format!("{}", filled_str.green())
    } else if score >= 50 {
        format!("{}", filled_str.yellow())
    } else {
        format!("{}", filled_str.red())
    };
    format!("{}{}", colored_filled, empty_str.dimmed())
}

fn score_text(score: u8) -> String {
    let num = if score >= 80 {
        format!("{}", score.green().bold())
    } else if score >= 50 {
        format!("{}", score.yellow().bold())
    } else {
        format!("{}", score.red().bold())
    };
    format!("{} {}", num, "/ 100".dimmed())
}

fn severity_count(count: usize, sev: Severity) -> String {
    if count == 0 {
        return format!("{}", count.dimmed());
    }
    match sev {
        Severity::Critical => format!("{}", count.red().bold()),
        Severity::High => format!("{}", count.yellow().bold()),
        Severity::Medium => format!("{}", count.cyan().bold()),
        Severity::Info => format!("{}", count.green().bold()),
    }
}

fn severity_badge(sev: Severity) -> String {
    match sev {
        Severity::Critical => format!("{}", " CRITICAL ".on_red().white().bold()),
        Severity::High => format!("{}", " HIGH ".on_yellow().black().bold()),
        Severity::Medium => format!("{}", " MEDIUM ".on_cyan().black().bold()),
        Severity::Info => format!("{}", " INFO ".on_green().black().bold()),
    }
}

/// Reconstruct the user's current CLI invocation with `--format prompt` appended
/// so they can copy and paste it directly.
fn suggested_prompt_command() -> String {
    let args: Vec<String> = std::env::args().collect();
    let bin = args
        .first()
        .and_then(|s| std::path::Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("pqc");

    let mut parts = vec![bin.to_string()];
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-f" || arg == "--format" {
            i += 2;
            continue;
        }
        if arg.starts_with("--format=") || arg == "--ai-prompt" {
            i += 1;
            continue;
        }
        if arg.contains(char::is_whitespace) {
            parts.push(format!("\"{}\"", arg));
        } else {
            parts.push(arg.clone());
        }
        i += 1;
    }
    parts.push("--format".to_string());
    parts.push("prompt".to_string());
    parts.join(" ")
}
