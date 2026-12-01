use crate::{
    model::{Finding, Severity},
    rules,
    scan::{
        add_file_ignore, extract_inline_comment, is_root_user_spec, parse_ignore_directive,
        push_finding, strip_inline_comment, InlineIgnores, RuleScope,
    },
};
use std::{collections::HashMap, path::Path};

struct Instruction {
    start_line: usize,
    op: String,
    value: String,
    raw_value: String,
}

#[derive(Clone, Default)]
struct StageState {
    user: Option<(String, usize)>,
    has_healthcheck: bool,
    is_scratch: bool,
}

fn ends_with_line_continuation(s: &str) -> Option<&str> {
    let trimmed = s.trim_end();
    if let Some(without_slash) = trimmed.strip_suffix('\\') {
        // An even number of trailing backslashes means the backslash itself is escaped.
        let slash_count = trimmed.chars().rev().take_while(|&c| c == '\\').count();
        if slash_count % 2 == 1 {
            return Some(without_slash.trim_end());
        }
    }
    None
}

fn extract_heredoc_delimiter(line: &str) -> Option<(String, bool)> {
    let idx = line.find("<<")?;
    let rest = &line[idx + 2..];
    let (strip_tabs, rest) = if let Some(after) = rest.strip_prefix('-') {
        (true, after)
    } else {
        (false, rest)
    };
    let token = rest.split_whitespace().next()?;
    let delim = token.trim_matches('"').trim_matches('\'');
    if delim.is_empty()
        || !delim
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some((delim.to_string(), strip_tabs))
}

fn parse_dockerfile(data: &str) -> (Vec<Instruction>, InlineIgnores) {
    let lines: Vec<&str> = data.lines().collect();
    let mut instructions = Vec::new();
    let mut ignores = InlineIgnores::default();
    let mut pending_scope: Option<RuleScope> = None;
    let mut i = 0;

    while i < lines.len() {
        let raw_trimmed = lines[i].trim();
        if raw_trimmed.is_empty() {
            i += 1;
            continue;
        }
        if let Some(comment) = raw_trimmed.strip_prefix('#') {
            if let Some((is_file, scope)) = parse_ignore_directive(comment) {
                if is_file {
                    add_file_ignore(&mut ignores, scope);
                } else {
                    match &mut pending_scope {
                        Some(existing) => existing.merge(scope),
                        None => pending_scope = Some(scope),
                    }
                }
            }
            i += 1;
            continue;
        }

        let start_line = i + 1;
        let mut combined = String::new();
        let mut heredoc: Option<(String, bool)> = None;

        if let Some(comment) = extract_inline_comment(lines[i]) {
            if let Some((is_file, scope)) = parse_ignore_directive(comment) {
                if is_file {
                    add_file_ignore(&mut ignores, scope);
                } else {
                    match &mut pending_scope {
                        Some(existing) => existing.merge(scope),
                        None => pending_scope = Some(scope),
                    }
                }
            }
        }

        loop {
            let current = lines[i];
            let trimmed = current.trim();
            if !combined.is_empty() && trimmed.starts_with('#') {
                // Docker ignores comment lines appearing inside a backslash continuation.
                i += 1;
                if i >= lines.len() {
                    break;
                }
                continue;
            }

            let without_comment = strip_inline_comment(trimmed);
            if let Some(before_slash) = ends_with_line_continuation(&without_comment) {
                if !combined.is_empty() && !before_slash.is_empty() {
                    combined.push(' ');
                }
                combined.push_str(before_slash);
                i += 1;
                if i >= lines.len() {
                    break;
                }
            } else {
                if !combined.is_empty() && !without_comment.is_empty() {
                    combined.push(' ');
                }
                combined.push_str(&without_comment);
                if heredoc.is_none() {
                    heredoc = extract_heredoc_delimiter(&without_comment);
                }
                i += 1;
                break;
            }
        }

        // Consume heredoc body if present so script lines are not parsed as Dockerfile instructions.
        let mut raw_with_heredoc = combined.clone();
        if let Some((delim, strip_tabs)) = heredoc {
            while i < lines.len() {
                let hline = lines[i];
                let candidate = if strip_tabs {
                    hline.trim_start_matches('\t').trim_end()
                } else {
                    hline.trim_end()
                };
                i += 1;
                raw_with_heredoc.push('\n');
                raw_with_heredoc.push_str(hline);
                if candidate == delim {
                    break;
                }
            }
        }

        if let Some(scope) = pending_scope.take() {
            ignores.line_scopes.insert(start_line, scope);
        }

        let trimmed_cmd = combined.trim();
        if trimmed_cmd.is_empty() {
            continue;
        }
        let mut parts = trimmed_cmd.splitn(2, char::is_whitespace);
        let op = parts.next().unwrap_or("").to_ascii_uppercase();
        let value = parts.next().unwrap_or("").trim().to_string();
        let mut raw_parts = raw_with_heredoc.trim().splitn(2, char::is_whitespace);
        let _ = raw_parts.next();
        let raw_value = raw_parts.next().unwrap_or("").trim().to_string();

        instructions.push(Instruction {
            start_line,
            op,
            value,
            raw_value,
        });
    }

    (instructions, ignores)
}

fn parse_from(value: &str) -> (String, Option<String>) {
    let tokens: Vec<&str> = value
        .split_whitespace()
        .filter(|t| !t.starts_with("--"))
        .collect();
    let image = tokens.first().copied().unwrap_or("").to_string();
    let alias = if tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("AS") {
        Some(tokens[2].to_ascii_lowercase())
    } else {
        None
    };
    (image, alias)
}

fn split_key_value_pairs(input: &str) -> Vec<(String, String)> {
    // Handles both `ENV KEY=VAL KEY2="VAL 2"` and legacy `ENV KEY VAL`.
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if !in_single => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            c if c.is_whitespace() && !in_single && !in_double => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }

    if tokens.iter().any(|t| t.contains('=')) {
        tokens
            .into_iter()
            .filter_map(|t| {
                let (k, v) = t.split_once('=')?;
                Some((k.to_string(), v.to_string()))
            })
            .collect()
    } else if tokens.len() >= 2 {
        vec![(tokens[0].clone(), tokens[1..].join(" "))]
    } else {
        vec![]
    }
}

fn has_remote_pipe_to_shell(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    let normalized = lower
        .replace("&&", ";")
        .replace("||", ";")
        .replace('\n', ";");
    for segment in normalized.split(';') {
        let stages: Vec<&str> = segment.split('|').map(str::trim).collect();
        if stages.len() < 2 {
            continue;
        }
        for pair in stages.windows(2) {
            let producer = pair[0];
            let consumer = pair[1];
            let fetches_remote = producer.split_whitespace().any(|tok| {
                let bin = tok.rsplit('/').next().unwrap_or(tok);
                bin == "curl" || bin == "wget"
            });
            let pipes_to_shell = consumer
                .split_whitespace()
                .filter(|tok| *tok != "sudo" && *tok != "env" && !tok.contains('='))
                .take(1)
                .any(|tok| {
                    let bin = tok.rsplit('/').next().unwrap_or(tok);
                    matches!(bin, "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh")
                });
            if fetches_remote && pipes_to_shell {
                return true;
            }
        }
    }
    false
}

fn stage_ignores_rule(ignores: &InlineIgnores, line: Option<usize>, rule_id: &str) -> bool {
    if ignores.is_line_ignored(line, rule_id) {
        return true;
    }
    ignores
        .line_scopes
        .values()
        .any(|scope| matches!(scope, RuleScope::Rules(set) if set.contains(rule_id)))
}

fn sensitive_exposed_ports(value: &str) -> Vec<String> {
    value
        .split_whitespace()
        .filter(|tok| !tok.contains('$'))
        .filter_map(|tok| {
            let port = tok.split('/').next().unwrap_or(tok).trim();
            if matches!(port, "22" | "23" | "3389" | "5900") {
                Some(port.to_string())
            } else {
                None
            }
        })
        .collect()
}

fn shell_segments(cmd: &str) -> Vec<&str> {
    cmd.split([';', '|', '\n'])
        .flat_map(|s| s.split("&&"))
        .flat_map(|s| s.split("||"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

fn uses_sudo(cmd: &str) -> bool {
    shell_segments(cmd).into_iter().any(|seg| {
        seg.split_whitespace()
            .find(|tok| !tok.contains('='))
            .is_some_and(|tok| tok.rsplit('/').next() == Some("sudo"))
    })
}

fn has_insecure_chmod(cmd: &str) -> bool {
    for seg in shell_segments(cmd) {
        let mut tokens = seg.split_whitespace().peekable();
        while let Some(tok) = tokens.next() {
            if tok.rsplit('/').next() != Some("chmod") {
                continue;
            }
            for arg in tokens.by_ref() {
                if arg.starts_with('-') {
                    continue;
                }
                let lower = arg.to_ascii_lowercase();
                if lower == "777"
                    || lower == "0777"
                    || lower.contains("a+rwx")
                    || lower.contains("o+w")
                    || lower.contains("o+rwx")
                    || lower.contains("+s")
                    || (lower.len() == 4
                        && lower.bytes().all(|b| matches!(b, b'0'..=b'7'))
                        && matches!(lower.as_bytes()[0], b'2' | b'4' | b'6' | b'7'))
                {
                    return true;
                }
                break;
            }
        }
    }
    false
}

pub fn scan(file: &Path, data: &str, out: &mut Vec<Finding>) {
    let (instructions, ignores) = parse_dockerfile(data);
    let mut stages: HashMap<String, StageState> = HashMap::new();
    let mut current: Option<StageState> = None;
    let mut current_alias: Option<String> = None;

    for inst in &instructions {
        match inst.op.as_str() {
            "FROM" => {
                if let (Some(alias), Some(state)) = (current_alias.take(), current.as_ref()) {
                    stages.insert(alias, state.clone());
                }
                let (image, alias) = parse_from(&inst.value);
                let img_lower = image.to_ascii_lowercase();
                if let Some(prev_stage) = stages.get(&img_lower) {
                    current = Some(prev_stage.clone());
                } else {
                    current = Some(StageState {
                        user: None,
                        has_healthcheck: false,
                        is_scratch: img_lower == "scratch",
                    });
                    if rules::is_unpinned_image(&image)
                        && !ignores.is_line_ignored(Some(inst.start_line), "DG-D003")
                    {
                        push_finding(
                            out,
                            file,
                            Some(format!("line {}", inst.start_line)),
                            Some(inst.start_line),
                            "DG-D003",
                            Severity::Low,
                            "Base image is not pinned",
                            "The image uses latest or has no tag.",
                            "Pin an appropriate version or digest.",
                        );
                    }
                }
                current_alias = alias;
            }
            "USER" => {
                if let Some(state) = current.as_mut() {
                    state.user = Some((inst.value.clone(), inst.start_line));
                }
            }
            "HEALTHCHECK" => {
                if let Some(state) = current.as_mut() {
                    state.has_healthcheck = !inst.value.eq_ignore_ascii_case("NONE");
                }
            }
            "ENV" | "ARG" => {
                if !ignores.is_line_ignored(Some(inst.start_line), "DG-D004") {
                    for (key, val) in split_key_value_pairs(&inst.value) {
                        if rules::is_sensitive_env_key(&key)
                            && rules::is_hardcoded_secret_value(&val)
                        {
                            push_finding(
                                out,
                                file,
                                Some(format!("line {}", inst.start_line)),
                                Some(inst.start_line),
                                "DG-D004",
                                Severity::High,
                                "Potential hardcoded secret in ENV or ARG",
                                &format!(
                                    "{} {} assigns a literal value to a sensitive variable name.",
                                    inst.op, key
                                ),
                                "Pass secrets at build or runtime via BuildKit secrets or runtime environment injection instead of hardcoding them.",
                            );
                        }
                    }
                }
            }
            "ADD" => {
                if !ignores.is_line_ignored(Some(inst.start_line), "DG-D005") {
                    let sources: Vec<&str> = inst
                        .value
                        .split_whitespace()
                        .filter(|t| !t.starts_with("--"))
                        .collect();
                    let is_remote = sources.iter().any(|s| {
                        let lower = s.to_ascii_lowercase();
                        lower.starts_with("http://")
                            || lower.starts_with("https://")
                            || lower.starts_with("ftp://")
                    });
                    if is_remote {
                        push_finding(
                            out,
                            file,
                            Some(format!("line {}", inst.start_line)),
                            Some(inst.start_line),
                            "DG-D005",
                            Severity::Medium,
                            "Remote URL fetched with ADD",
                            "ADD downloads remote files without checksum verification.",
                            "Use curl/wget with checksum verification or COPY for local files.",
                        );
                    } else {
                        push_finding(
                            out,
                            file,
                            Some(format!("line {}", inst.start_line)),
                            Some(inst.start_line),
                            "DG-D005",
                            Severity::Low,
                            "ADD instruction used instead of COPY",
                            "ADD implicitly extracts archives and supports remote URLs.",
                            "Prefer COPY unless automatic local archive extraction is explicitly required.",
                        );
                    }
                }
            }
            "EXPOSE" if !ignores.is_line_ignored(Some(inst.start_line), "DG-D008") => {
                for port in sensitive_exposed_ports(&inst.value) {
                    push_finding(
                        out,
                        file,
                        Some(format!("line {}", inst.start_line)),
                        Some(inst.start_line),
                        "DG-D008",
                        Severity::Medium,
                        "Sensitive remote administration port exposed",
                        &format!("Port {port} is exposed; remote administration daemons should generally not run inside containers."),
                        "Remove SSH/RDP/VNC services from the image and use container runtime exec or bastion tooling instead.",
                    );
                }
            }
            "RUN" => {
                if !ignores.is_line_ignored(Some(inst.start_line), "DG-D006")
                    && has_remote_pipe_to_shell(&inst.raw_value)
                {
                    push_finding(
                        out,
                        file,
                        Some(format!("line {}", inst.start_line)),
                        Some(inst.start_line),
                        "DG-D006",
                        Severity::Medium,
                        "Remote script piped directly to shell",
                        "Downloading and piping an unverified remote script directly into a shell risks executing tampered code.",
                        "Download the script, verify its checksum or signature, and inspect/execute it explicitly.",
                    );
                }
                if !ignores.is_line_ignored(Some(inst.start_line), "DG-D009")
                    && uses_sudo(&inst.raw_value)
                {
                    push_finding(
                        out,
                        file,
                        Some(format!("line {}", inst.start_line)),
                        Some(inst.start_line),
                        "DG-D009",
                        Severity::Low,
                        "sudo used inside RUN instruction",
                        "Invoking sudo during image builds is unnecessary and can leave setuid tooling behind.",
                        "Switch users with the Dockerfile USER instruction instead of using sudo.",
                    );
                }
                if !ignores.is_line_ignored(Some(inst.start_line), "DG-D010")
                    && has_insecure_chmod(&inst.raw_value)
                {
                    push_finding(
                        out,
                        file,
                        Some(format!("line {}", inst.start_line)),
                        Some(inst.start_line),
                        "DG-D010",
                        Severity::Medium,
                        "World-writable or setuid/setgid chmod in RUN",
                        "Granting 777/world-writable or setuid/setgid permissions weakens container filesystem isolation.",
                        "Apply least-privilege file modes (such as 755 or 644) and avoid setuid/setgid bits.",
                    );
                }
            }
            _ => {}
        }
    }

    if let Some(state) = current {
        match state.user {
            None => {
                if !stage_ignores_rule(&ignores, None, "DG-D001") {
                    push_finding(
                        out,
                        file,
                        None,
                        None,
                        "DG-D001",
                        Severity::Medium,
                        "Final stage user is unspecified",
                        "The effective user depends on the base image and cannot be verified from this file.",
                        "Verify the base image user and specify an appropriate non-root USER.",
                    );
                }
            }
            Some((u, line))
                if is_root_user_spec(&u) && !ignores.is_line_ignored(Some(line), "DG-D002") =>
            {
                push_finding(
                    out,
                    file,
                    Some(format!("line {line}")),
                    Some(line),
                    "DG-D002",
                    Severity::High,
                    "Final stage explicitly uses root",
                    "The final USER instruction selects root.",
                    "Use a dedicated non-root user when possible.",
                );
            }
            _ => {}
        }

        if !state.is_scratch
            && !state.has_healthcheck
            && !stage_ignores_rule(&ignores, None, "DG-D007")
        {
            push_finding(
                out,
                file,
                None,
                None,
                "DG-D007",
                Severity::Low,
                "Final stage has no HEALTHCHECK",
                "No HEALTHCHECK instruction is configured in the final stage.",
                "Add a HEALTHCHECK instruction so orchestrators can monitor container health.",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RuleCategory;

    fn scan_dockerfile_str(content: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        scan(Path::new("Dockerfile"), content, &mut findings);
        findings
    }

    #[test]
    fn dockerfile_triggers_all_rules_without_leaking_secrets() {
        let df = "\
FROM ubuntu
ARG API_KEY=hardcoded_secret_xyz
ENV DB_PASSWORD=\"super_secret_pw\"
ADD https://example.com/install.sh /tmp/install.sh
RUN curl -fsSL https://example.com/setup.sh | bash && sudo chmod 777 /tmp/work
EXPOSE 22
USER root # temporary root
";
        let findings = scan_dockerfile_str(df);
        for rule in rules::RULES
            .iter()
            .filter(|r| r.category == RuleCategory::Dockerfile && r.id != "DG-D001")
        {
            assert!(
                findings.iter().any(|f| f.rule_id == rule.id),
                "missing dockerfile rule {}",
                rule.id
            );
        }
        for f in &findings {
            assert!(!f.detail.contains("hardcoded_secret_xyz"));
            assert!(!f.detail.contains("super_secret_pw"));
        }

        let no_user_findings = scan_dockerfile_str("FROM alpine:3.20\nHEALTHCHECK CMD true\n");
        assert!(no_user_findings.iter().any(|f| f.rule_id == "DG-D001"));
    }

    #[test]
    fn dockerfile_handles_multistage_heredoc_continuations_and_ignores() {
        let df = "\
FROM alpine:3.20 AS base
RUN adduser -D app && \\
    # inline comment inside continuation
    mkdir -p /app
USER app
HEALTHCHECK CMD true

FROM base
RUN <<EOF
FROM scratch
USER root
EOF
";
        let findings = scan_dockerfile_str(df);
        assert!(
            findings.is_empty(),
            "expected no findings for inherited stage & heredoc, got {:?}",
            findings.iter().map(|f| f.rule_id).collect::<Vec<_>>()
        );

        let ignored = "\
# duckguard:ignore DG-D003
FROM ubuntu:latest
# duckguard:ignore DG-D007
USER 1000
";
        let ignored_findings = scan_dockerfile_str(ignored);
        assert!(ignored_findings.is_empty());
    }
}
