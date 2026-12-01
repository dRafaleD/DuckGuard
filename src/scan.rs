use crate::{
    discovery,
    model::{Finding, Severity},
    rules,
};
use serde_yaml_ng::Value;
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
};

#[derive(Debug, Clone)]
enum RuleScope {
    All,
    Rules(HashSet<String>),
}

impl RuleScope {
    fn matches(&self, rule_id: &str) -> bool {
        match self {
            Self::All => true,
            Self::Rules(set) => set.contains(&rule_id.to_ascii_uppercase()),
        }
    }

    fn merge(&mut self, other: RuleScope) {
        match (self, other) {
            (Self::All, _) => {}
            (this, Self::All) => *this = Self::All,
            (Self::Rules(existing), Self::Rules(more)) => existing.extend(more),
        }
    }
}

#[derive(Debug, Default)]
struct InlineIgnores {
    ignore_all_file: bool,
    file_rules: HashSet<String>,
    line_scopes: HashMap<usize, RuleScope>,
    service_scopes: HashMap<String, RuleScope>,
}

impl InlineIgnores {
    fn is_line_ignored(&self, line: Option<usize>, rule_id: &str) -> bool {
        if self.ignore_all_file || self.file_rules.contains(&rule_id.to_ascii_uppercase()) {
            return true;
        }
        line.is_some_and(|ln| {
            self.line_scopes
                .get(&ln)
                .is_some_and(|s| s.matches(rule_id))
        })
    }

    fn is_service_ignored(&self, service: &str, rule_id: &str) -> bool {
        if self.ignore_all_file || self.file_rules.contains(&rule_id.to_ascii_uppercase()) {
            return true;
        }
        self.service_scopes
            .get(service)
            .is_some_and(|s| s.matches(rule_id))
    }
}

fn parse_ignore_directive(comment: &str) -> Option<(bool, RuleScope)> {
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

fn add_file_ignore(ignores: &mut InlineIgnores, scope: RuleScope) {
    match scope {
        RuleScope::All => ignores.ignore_all_file = true,
        RuleScope::Rules(set) => ignores.file_rules.extend(set),
    }
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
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
        dockerfile(file, &data, out);
        Ok(())
    } else {
        compose(file, &data, out)
    }
}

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

fn strip_inline_comment(s: &str) -> String {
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

fn extract_inline_comment(s: &str) -> Option<&str> {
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

        // Collect line-level inline ignore from the instruction line itself.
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

fn is_root_user_spec(user: &str) -> bool {
    let first = user.trim().split(':').next().unwrap_or("").trim();
    matches!(first, "root" | "0")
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
    // Split on shell command separators (&&, ||, ;) and inspect pipelines inside each command.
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
    // Also allow `# duckguard:ignore DG-D001` or `DG-D007` anywhere in the file.
    ignores
        .line_scopes
        .values()
        .any(|scope| matches!(scope, RuleScope::Rules(set) if set.contains(rule_id)))
}

fn dockerfile(file: &Path, data: &str, out: &mut Vec<Finding>) {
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
            "RUN"
                if !ignores.is_line_ignored(Some(inst.start_line), "DG-D006")
                    && has_remote_pipe_to_shell(&inst.raw_value) =>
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

fn parse_compose_ignores(data: &str) -> InlineIgnores {
    let mut ignores = InlineIgnores::default();
    let mut in_services = false;
    let mut services_indent: usize = 0;
    let mut service_key_indent: Option<usize> = None;
    let mut current_service: Option<String> = None;
    let mut pending_scope: Option<RuleScope> = None;

    for raw in data.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();

        if let Some(comment) = trimmed.strip_prefix('#') {
            if let Some((is_file, scope)) = parse_ignore_directive(comment) {
                if is_file {
                    add_file_ignore(&mut ignores, scope);
                } else if in_services
                    && service_key_indent.is_some_and(|si| indent > si)
                    && current_service.is_some()
                {
                    if let Some(svc) = current_service.as_deref() {
                        ignores
                            .service_scopes
                            .entry(svc.to_string())
                            .and_modify(|existing| existing.merge(scope.clone()))
                            .or_insert(scope);
                    }
                } else {
                    match &mut pending_scope {
                        Some(existing) => existing.merge(scope),
                        None => pending_scope = Some(scope),
                    }
                }
            }
            continue;
        }

        // Top-level or services section transition
        if !in_services {
            if trimmed.starts_with("services:") {
                in_services = true;
                services_indent = indent;
                pending_scope = None;
            } else if let Some(comment) = extract_inline_comment(trimmed) {
                if let Some((_, scope)) = parse_ignore_directive(comment) {
                    add_file_ignore(&mut ignores, scope);
                }
            }
            continue;
        }

        if indent <= services_indent {
            in_services = false;
            current_service = None;
            service_key_indent = None;
            pending_scope = None;
            continue;
        }

        // Detect service key under `services:`
        let is_service_line = match service_key_indent {
            None => true,
            Some(si) => indent == si,
        };
        if is_service_line {
            let clean = strip_inline_comment(trimmed);
            if let Some(key) = clean.strip_suffix(':').or_else(|| {
                clean
                    .split_once(':')
                    .map(|(k, _)| k)
                    .filter(|_| !clean.starts_with('-'))
            }) {
                let svc_name = key.trim().trim_matches('"').trim_matches('\'').to_string();
                service_key_indent = Some(indent);
                current_service = Some(svc_name.clone());
                if let Some(scope) = pending_scope.take() {
                    ignores
                        .service_scopes
                        .entry(svc_name.clone())
                        .and_modify(|existing| existing.merge(scope.clone()))
                        .or_insert(scope);
                }
                if let Some(comment) = extract_inline_comment(trimmed) {
                    if let Some((is_file, scope)) = parse_ignore_directive(comment) {
                        if is_file {
                            add_file_ignore(&mut ignores, scope);
                        } else {
                            ignores
                                .service_scopes
                                .entry(svc_name)
                                .and_modify(|existing| existing.merge(scope.clone()))
                                .or_insert(scope);
                        }
                    }
                }
                continue;
            }
        }

        if let (Some(svc), Some(comment)) =
            (current_service.as_deref(), extract_inline_comment(trimmed))
        {
            if let Some((is_file, scope)) = parse_ignore_directive(comment) {
                if is_file {
                    add_file_ignore(&mut ignores, scope);
                } else {
                    ignores
                        .service_scopes
                        .entry(svc.to_string())
                        .and_modify(|existing| existing.merge(scope.clone()))
                        .or_insert(scope);
                }
            }
        }
    }

    ignores
}

fn is_compose_port_all_interfaces(s: &str) -> bool {
    let raw = s.trim();
    if raw.is_empty() || raw.contains('$') {
        return false;
    }
    // Strip optional `/tcp` or `/udp` or `/sctp` suffix.
    let without_proto = raw.split('/').next().unwrap_or(raw).trim();
    if without_proto.starts_with('[') {
        if let Some(end_bracket) = without_proto.find(']') {
            let ip = &without_proto[1..end_bracket];
            return ip == "::" || ip == "0.0.0.0";
        }
        return false;
    }

    let colons = without_proto.matches(':').count();
    match colons {
        0 => true, // Bare container port (e.g. "80") publishes on 0.0.0.0:<random>
        1 => true, // "host:container" defaults host IP to 0.0.0.0 / ::
        2 => {
            let host_ip = without_proto.split(':').next().unwrap_or("");
            matches!(host_ip, "" | "0.0.0.0")
        }
        _ => without_proto.starts_with(":::"),
    }
}

fn compose(file: &Path, data: &str, out: &mut Vec<Finding>) -> Result<(), String> {
    let root: Value = serde_yaml_ng::from_str(data).map_err(|e| format!("invalid YAML: {e}"))?;
    if !root.is_mapping() {
        return Err("Compose document root must be a mapping".into());
    }
    let Some(services_val) = root.get("services") else {
        return Ok(());
    };
    if services_val.is_null() {
        return Ok(());
    }
    let services = services_val
        .as_mapping()
        .ok_or("missing or invalid services mapping")?;

    let ignores = parse_compose_ignores(data);

    for (name, service) in services {
        let name = name.as_str().unwrap_or("<unknown>");
        let loc = Some(format!("service {name}"));
        if !service.is_mapping() {
            return Err(format!("service {name} must be a mapping"));
        }

        if service.get("privileged").and_then(Value::as_bool) == Some(true)
            && !ignores.is_service_ignored(name, "DG-C001")
        {
            push_finding(
                out,
                file,
                loc.clone(),
                None,
                "DG-C001",
                Severity::Critical,
                "Privileged service",
                "Privileged mode grants broad host privileges.",
                "Remove privileged mode and grant only necessary permissions.",
            );
        }

        if !ignores.is_service_ignored(name, "DG-C002") {
            for key in ["network_mode", "pid", "ipc", "userns_mode"] {
                if service.get(key).and_then(Value::as_str) == Some("host") {
                    push_finding(
                        out,
                        file,
                        loc.clone(),
                        None,
                        "DG-C002",
                        Severity::High,
                        "Host namespace shared",
                        &format!("{key} is set to host."),
                        "Use an isolated namespace where possible.",
                    );
                }
            }
        }

        if !ignores.is_service_ignored(name, "DG-C003") {
            if let Some(volumes) = service.get("volumes").and_then(Value::as_sequence) {
                for v in volumes {
                    let source = v
                        .as_str()
                        .and_then(|s| s.split(':').next())
                        .or_else(|| v.get("source").and_then(Value::as_str))
                        .unwrap_or("");
                    if let Some(risk) = rules::classify_sensitive_mount(source) {
                        let (sev, title, detail, rec) = match risk {
                            rules::MountRisk::DockerSocket => (
                                Severity::Critical,
                                "Docker socket mounted",
                                format!("Host Docker socket {source} is mounted; this can grant control over the host."),
                                "Remove the socket mount or use a narrowly scoped proxy.",
                            ),
                            rules::MountRisk::SensitiveHostPath => (
                                Severity::High,
                                "Sensitive host path mounted",
                                format!("Sensitive host path {source} is bind-mounted into the service."),
                                "Remove the host mount or mount only a specific non-sensitive subdirectory.",
                            ),
                        };
                        push_finding(
                            out,
                            file,
                            loc.clone(),
                            None,
                            "DG-C003",
                            sev,
                            title,
                            &detail,
                            rec,
                        );
                    }
                }
            }
        }

        if !ignores.is_service_ignored(name, "DG-C004") {
            if let Some(caps) = service.get("cap_add").and_then(Value::as_sequence) {
                for cap in caps.iter().filter_map(Value::as_str) {
                    if let Some(norm) = rules::normalize_dangerous_capability(cap) {
                        push_finding(
                            out,
                            file,
                            loc.clone(),
                            None,
                            "DG-C004",
                            Severity::High,
                            "Powerful capability added",
                            &format!("Capability {norm} is explicitly granted."),
                            "Remove unnecessary capabilities and apply least privilege.",
                        );
                    }
                }
            }
        }

        if !ignores.is_service_ignored(name, "DG-C005") {
            if let Some(ports) = service.get("ports").and_then(Value::as_sequence) {
                for port in ports {
                    let exposed = if let Some(s) = port.as_str() {
                        is_compose_port_all_interfaces(s)
                    } else if port.is_number() {
                        true
                    } else {
                        port.get("published").is_some()
                            && matches!(
                                port.get("host_ip").and_then(Value::as_str),
                                None | Some("" | "0.0.0.0" | "::")
                            )
                    };
                    if exposed {
                        push_finding(
                            out,
                            file,
                            loc.clone(),
                            None,
                            "DG-C005",
                            Severity::Medium,
                            "Port published on all interfaces",
                            "The published port may be reachable from external networks, depending on host firewall settings.",
                            "Bind to localhost or a specific interface when external access is unnecessary.",
                        );
                    }
                }
            }
        }

        if !ignores.is_service_ignored(name, "DG-C006") {
            let user = service.get("user");
            if user.and_then(Value::as_str).is_some_and(is_root_user_spec)
                || user.and_then(Value::as_i64) == Some(0)
            {
                push_finding(
                    out,
                    file,
                    loc.clone(),
                    None,
                    "DG-C006",
                    Severity::High,
                    "Service explicitly uses root",
                    "The Compose user setting selects root.",
                    "Run with a suitable non-root user.",
                );
            }
        }

        if !ignores.is_service_ignored(name, "DG-C007") {
            if let Some(opts) = service.get("security_opt").and_then(Value::as_sequence) {
                for opt in opts.iter().filter_map(Value::as_str) {
                    if let Some(label) = rules::classify_insecure_security_opt(opt) {
                        push_finding(
                            out,
                            file,
                            loc.clone(),
                            None,
                            "DG-C007",
                            Severity::High,
                            "Insecure security_opt configuration",
                            &format!("security_opt sets {label}, weakening container isolation."),
                            "Remove unconfined/disabled security options and prefer no-new-privileges:true.",
                        );
                    }
                }
            }
        }

        if !ignores.is_service_ignored(name, "DG-C008")
            && service.get("read_only").and_then(Value::as_bool) != Some(true)
        {
            push_finding(
                out,
                file,
                loc.clone(),
                None,
                "DG-C008",
                Severity::Low,
                "Writable service root filesystem",
                "The service root filesystem is writable (read_only: true is not set).",
                "Set read_only: true and use tmpfs or volumes for writable paths.",
            );
        }

        if !ignores.is_service_ignored(name, "DG-C009") {
            let limits = service
                .get("deploy")
                .and_then(|d| d.get("resources"))
                .and_then(|r| r.get("limits"));
            let has_mem = service.get("mem_limit").is_some()
                || limits.and_then(|l| l.get("memory")).is_some();
            let has_cpu = service.get("cpus").is_some()
                || service.get("cpu_quota").is_some()
                || limits.and_then(|l| l.get("cpus")).is_some();
            if !has_mem || !has_cpu {
                let missing = match (has_mem, has_cpu) {
                    (false, false) => "memory and CPU limits",
                    (false, true) => "memory limit",
                    (true, false) => "CPU limit",
                    (true, true) => unreachable!(),
                };
                push_finding(
                    out,
                    file,
                    loc.clone(),
                    None,
                    "DG-C009",
                    Severity::Low,
                    "Missing resource limits",
                    &format!("The service does not configure explicit {missing}."),
                    "Configure deploy.resources.limits (or mem_limit/cpus) to prevent resource exhaustion.",
                );
            }
        }

        if !ignores.is_service_ignored(name, "DG-C010") {
            if let Some(image) = service.get("image").and_then(Value::as_str) {
                if rules::is_unpinned_image(image) {
                    push_finding(
                        out,
                        file,
                        loc.clone(),
                        None,
                        "DG-C010",
                        Severity::Low,
                        "Service image uses latest or no tag",
                        "The Compose service image uses :latest or omits an explicit version tag.",
                        "Pin an explicit version tag or immutable image digest.",
                    );
                }
            }
        }

        if !ignores.is_service_ignored(name, "DG-C011") {
            if let Some(env) = service.get("environment") {
                if let Some(map) = env.as_mapping() {
                    for (k, v) in map {
                        let Some(key) = k.as_str() else { continue };
                        let val_str = v
                            .as_str()
                            .map(str::to_string)
                            .or_else(|| v.as_i64().map(|n| n.to_string()));
                        if let Some(val) = val_str {
                            if rules::is_sensitive_env_key(key)
                                && rules::is_hardcoded_secret_value(&val)
                            {
                                push_finding(
                                    out,
                                    file,
                                    loc.clone(),
                                    None,
                                    "DG-C011",
                                    Severity::High,
                                    "Potential hardcoded secret in environment",
                                    &format!("Environment key {key} contains a literal value."),
                                    "Use Docker secrets, env_file outside VCS, or ${VAR} substitution instead of hardcoding credentials.",
                                );
                            }
                        }
                    }
                } else if let Some(seq) = env.as_sequence() {
                    for item in seq.iter().filter_map(Value::as_str) {
                        if let Some((key, val)) = item.split_once('=') {
                            if rules::is_sensitive_env_key(key)
                                && rules::is_hardcoded_secret_value(val)
                            {
                                push_finding(
                                    out,
                                    file,
                                    loc.clone(),
                                    None,
                                    "DG-C011",
                                    Severity::High,
                                    "Potential hardcoded secret in environment",
                                    &format!("Environment key {key} contains a literal value."),
                                    "Use Docker secrets, env_file outside VCS, or ${VAR} substitution instead of hardcoding credentials.",
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RuleCategory;

    fn scan_dockerfile_str(content: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        dockerfile(Path::new("Dockerfile"), content, &mut findings);
        findings
    }

    fn scan_compose_str(content: &str) -> Result<Vec<Finding>, String> {
        let mut findings = Vec::new();
        compose(Path::new("compose.yml"), content, &mut findings)?;
        Ok(findings)
    }

    #[test]
    fn dockerfile_triggers_all_rules_without_leaking_secrets() {
        let df = "\
FROM ubuntu
ARG API_KEY=hardcoded_secret_xyz
ENV DB_PASSWORD=\"super_secret_pw\"
ADD https://example.com/install.sh /tmp/install.sh
RUN curl -fsSL https://example.com/setup.sh | bash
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

    #[test]
    fn compose_triggers_all_rules_and_honors_inline_ignores() {
        let yml = "\
services:
  web:
    image: nginx:latest
    privileged: true
    network_mode: host
    ipc: host
    userns_mode: host
    user: 0
    cap_add:
      - CAP_SYS_ADMIN
      - net_admin
    security_opt:
      - seccomp:unconfined
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /etc:/host_etc:ro
    ports:
      - \"8080:80\"
      - target: 8443
        published: 8443
        host_ip: \"\"
    environment:
      JWT_SECRET: hardcoded_jwt_999
      SAFE_REF: ${RUNTIME_SECRET}
";
        let findings = scan_compose_str(yml).unwrap();
        for rule in rules::RULES
            .iter()
            .filter(|r| r.category == RuleCategory::Compose)
        {
            assert!(
                findings.iter().any(|f| f.rule_id == rule.id),
                "missing compose rule {}",
                rule.id
            );
        }
        let sec = findings.iter().find(|f| f.rule_id == "DG-C011").unwrap();
        assert!(sec.detail.contains("JWT_SECRET"));
        assert!(!sec.detail.contains("hardcoded_jwt_999"));
        assert_eq!(
            findings.iter().filter(|f| f.rule_id == "DG-C011").count(),
            1
        );

        let ignored_yml = "\
services:
  # duckguard:ignore DG-C008, DG-C009
  api:
    image: ghcr.io/org/api:1.4.2
    user: \"1000:1000\"
    ports:
      - \"127.0.0.1:8080:8080\"
";
        let ignored_findings = scan_compose_str(ignored_yml).unwrap();
        assert!(ignored_findings.is_empty());
    }

    #[test]
    fn compose_hardened_and_fragment_files_succeed() {
        let hardened = "\
services:
  api:
    image: ghcr.io/org/api:2.1.0
    user: \"10001:10001\"
    read_only: true
    security_opt:
      - no-new-privileges:true
    ports:
      - \"127.0.0.1:8080:8080\"
    environment:
      - DB_PASSWORD=${DB_PASSWORD}
    deploy:
      resources:
        limits:
          memory: 256M
          cpus: \"0.5\"
";
        let findings = scan_compose_str(hardened).unwrap();
        assert!(findings.is_empty());

        let fragment = "\
networks:
  backend:
    driver: bridge
";
        let frag_findings = scan_compose_str(fragment).unwrap();
        assert!(frag_findings.is_empty());
    }
}
