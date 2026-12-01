use crate::model::{Finding, Severity};
use std::fmt::Write;

pub fn severity_counts(findings: &[Finding]) -> (usize, usize, usize, usize) {
    let (mut crit, mut high, mut med, mut low) = (0, 0, 0, 0);
    for f in findings {
        match f.severity {
            Severity::Critical => crit += 1,
            Severity::High => high += 1,
            Severity::Medium => med += 1,
            Severity::Low => low += 1,
        }
    }
    (crit, high, med, low)
}

fn escape_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Renders findings and errors as a GitHub-flavored Markdown report.
pub fn render(
    title: &str,
    target_label: &str,
    target_count: usize,
    findings: &[Finding],
    errors: &[String],
) -> String {
    let mut out = String::new();
    let (crit, high, med, low) = severity_counts(findings);

    let _ = writeln!(out, "## {title}\n");
    let _ = writeln!(
        out,
        "**Scanned:** {target_count} {target_label} | **Findings:** {} ({crit} critical, {high} high, {med} medium, {low} low) | **Errors:** {}\n",
        findings.len(),
        errors.len()
    );

    if findings.is_empty() {
        let _ = writeln!(out, "No security findings detected.\n");
    } else {
        let _ = writeln!(
            out,
            "| Severity | Rule | Target | Finding | Recommendation |"
        );
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for f in findings {
            let target = match &f.location {
                Some(loc) => format!("`{}` ({loc})", escape_cell(&f.file)),
                None => format!("`{}`", escape_cell(&f.file)),
            };
            let _ = writeln!(
                out,
                "| **{}** | `{}` | {} | {} — {} | {} |",
                f.severity,
                f.rule_id,
                target,
                escape_cell(f.title),
                escape_cell(&f.detail),
                escape_cell(f.recommendation)
            );
        }
        let _ = writeln!(out);
    }

    if !errors.is_empty() {
        let _ = writeln!(out, "### Errors\n");
        for err in errors {
            let _ = writeln!(out, "- {}", escape_cell(err));
        }
        let _ = writeln!(out);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_markdown_table_and_escapes_pipes() {
        let findings = vec![Finding {
            rule_id: "DG-D006",
            severity: Severity::Medium,
            title: "Remote script piped directly to shell",
            file: "Dockerfile".to_string(),
            location: Some("line 3".to_string()),
            line: Some(3),
            detail: "curl | sh used".to_string(),
            recommendation: "Verify checksum first.",
        }];
        let md = render("DuckGuard Report", "file(s)", 1, &findings, &[]);
        assert!(md.contains("| Severity | Rule | Target | Finding | Recommendation |"));
        assert!(md.contains("curl \\| sh used"));
        assert!(md.contains("1 medium"));
    }
}
