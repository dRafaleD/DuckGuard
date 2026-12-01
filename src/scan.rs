use crate::{
    compose, discovery, dockerfile,
    model::{Finding, Severity},
};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
};

#[derive(Debug, Clone)]
pub enum RuleScope {
    All,
    Rules(HashSet<String>),
}

impl RuleScope {
    pub fn matches(&self, rule_id: &str) -> bool {
        match self {
            Self::All => true,
            Self::Rules(set) => set.contains(&rule_id.to_ascii_uppercase()),
        }
    }

    pub fn merge(&mut self, other: RuleScope) {
        match (self, other) {
            (Self::All, _) => {}
            (this, Self::All) => *this = Self::All,
            (Self::Rules(existing), Self::Rules(more)) => existing.extend(more),
        }
    }
}

#[derive(Debug, Default)]
pub struct InlineIgnores {
    pub ignore_all_file: bool,
    pub file_rules: HashSet<String>,
    pub line_scopes: HashMap<usize, RuleScope>,
    pub service_scopes: HashMap<String, RuleScope>,
}

impl InlineIgnores {
    pub fn is_line_ignored(&self, line: Option<usize>, rule_id: &str) -> bool {
        if self.ignore_all_file || self.file_rules.contains(&rule_id.to_ascii_uppercase()) {
            return true;
        }
        line.is_some_and(|ln| {
            self.line_scopes
                .get(&ln)
                .is_some_and(|s| s.matches(rule_id))
        })
    }

    pub fn is_service_ignored(&self, service: &str, rule_id: &str) -> bool {
        if self.ignore_all_file || self.file_rules.contains(&rule_id.to_ascii_uppercase()) {
            return true;
        }
        self.service_scopes
            .get(service)
            .is_some_and(|s| s.matches(rule_id))
    }
}

pub fn parse_ignore_directive(comment: &str) -> Option<(bool, RuleScope)> {
    let lower = comment.to_ascii_lowercase();
    let (is_file, rest) = if let Some(idx) = lower.find("duckguard:ignore-file") {
        (true, &comment[idx + "duckguard:ignore-file".len()..])
    } else {
        let idx = lower.find("duckguard:ignore")?;
        (false, &comment[idx + "duckguard:ignore".len()..])
    };

    let tokens: HashSet<String> = rest
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.to_ascii_uppercase().starts_with("DG-"))
        .map(|s| s.to_ascii_uppercase())
        .collect();

    let scope = if tokens.is_empty() {
        RuleScope::All
    } else {
        RuleScope::Rules(tokens)
    };
    Some((is_file, scope))
}

pub fn add_file_ignore(ignores: &mut InlineIgnores, scope: RuleScope) {
    match scope {
        RuleScope::All => ignores.ignore_all_file = true,
        RuleScope::Rules(set) => ignores.file_rules.extend(set),
    }
}

pub fn strip_inline_comment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_ws = true;

    for ch in s.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            prev_ws = false;
            continue;
        }
        match ch {
            '\\' if !in_single => {
                escaped = true;
                out.push(ch);
                prev_ws = false;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                out.push(ch);
                prev_ws = false;
            }
            '"' if !in_single => {
                in_double = !in_double;
                out.push(ch);
                prev_ws = false;
            }
            '#' if !in_single && !in_double && prev_ws => break,
            _ => {
                prev_ws = ch.is_whitespace();
                out.push(ch);
            }
        }
    }
    out.trim_end().to_string()
}

pub fn extract_inline_comment(s: &str) -> Option<&str> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_ws = true;

    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            prev_ws = false;
            continue;
        }
        match ch {
            '\\' if !in_single => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double && prev_ws => return Some(&s[idx + 1..]),
            _ => {}
        }
        prev_ws = ch.is_whitespace();
    }
    None
}

pub fn is_root_user_spec(user: &str) -> bool {
    let first = user.trim().split(':').next().unwrap_or("").trim();
    matches!(first, "root" | "0")
}

#[allow(clippy::too_many_arguments)]
pub fn push_finding(
    out: &mut Vec<Finding>,
    file: &Path,
    loc: Option<String>,
    line: Option<usize>,
    id: &'static str,
    severity: Severity,
    title: &'static str,
    detail: &str,
    recommendation: &'static str,
) {
    out.push(Finding {
        rule_id: id,
        severity,
        title,
        file: file.display().to_string(),
        location: loc,
        line,
        detail: detail.to_string(),
        recommendation,
    });
}

pub fn scan_file(file: &Path, out: &mut Vec<Finding>) -> Result<(), String> {
    let data = fs::read_to_string(file).map_err(|e| e.to_string())?;
    if discovery::kind(file) == Some(true) {
        dockerfile::scan(file, &data, out);
        Ok(())
    } else {
        compose::scan(file, &data, out)
    }
}
