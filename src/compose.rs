use crate::{
    model::{Finding, Severity},
    rules,
    scan::{
        add_file_ignore, extract_inline_comment, is_root_user_spec, parse_ignore_directive,
        push_finding, strip_inline_comment, InlineIgnores, RuleScope,
    },
};
use serde_yaml_ng::Value;
use std::path::Path;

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

fn collect_secret_keys(container: &Value) -> Vec<String> {
    let mut keys = Vec::new();
    if let Some(map) = container.as_mapping() {
        for (k, v) in map {
            let Some(key) = k.as_str() else { continue };
            let val_str = v
                .as_str()
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()));
            if let Some(val) = val_str {
                if rules::is_sensitive_env_key(key) && rules::is_hardcoded_secret_value(&val) {
                    keys.push(key.to_string());
                }
            }
        }
    } else if let Some(seq) = container.as_sequence() {
        for item in seq.iter().filter_map(Value::as_str) {
            if let Some((key, val)) = item.split_once('=') {
                if rules::is_sensitive_env_key(key) && rules::is_hardcoded_secret_value(val) {
                    keys.push(key.to_string());
                }
            }
        }
    }
    keys
}

fn is_compose_port_all_interfaces(s: &str) -> bool {
    let raw = s.trim();
    if raw.is_empty() || raw.contains('$') {
        return false;
    }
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
        0 => true,
        1 => true,
        2 => {
            let host_ip = without_proto.split(':').next().unwrap_or("");
            matches!(host_ip, "" | "0.0.0.0")
        }
        _ => without_proto.starts_with(":::"),
    }
}

pub fn scan(file: &Path, data: &str, out: &mut Vec<Finding>) -> Result<(), String> {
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
                for key in collect_secret_keys(env) {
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

        if !ignores.is_service_ignored(name, "DG-C012") {
            let drops_all = service
                .get("cap_drop")
                .and_then(Value::as_sequence)
                .is_some_and(|seq| {
                    seq.iter().filter_map(Value::as_str).any(|c| {
                        let norm = c.trim().to_ascii_uppercase();
                        norm == "ALL" || norm == "CAP_ALL"
                    })
                });
            if !drops_all {
                push_finding(
                    out,
                    file,
                    loc.clone(),
                    None,
                    "DG-C012",
                    Severity::Medium,
                    "Capabilities are not dropped with cap_drop: [ALL]",
                    "Default Linux capabilities remain granted because cap_drop does not include ALL.",
                    "Add cap_drop: [ALL] and selectively add back only required capabilities.",
                );
            }
        }

        if !ignores.is_service_ignored(name, "DG-C013") {
            if let Some(build_args) = service.get("build").and_then(|b| b.get("args")) {
                for key in collect_secret_keys(build_args) {
                    push_finding(
                        out,
                        file,
                        loc.clone(),
                        None,
                        "DG-C013",
                        Severity::High,
                        "Potential hardcoded secret in Compose build args",
                        &format!("Build arg {key} contains a literal value that may be baked into image layers."),
                        "Use BuildKit secrets or ${VAR} references instead of hardcoding secrets in build.args.",
                    );
                }
            }
        }

        if !ignores.is_service_ignored(name, "DG-C014") {
            if let Some(devices) = service.get("devices").and_then(Value::as_sequence) {
                for dev in devices {
                    let host_dev = dev
                        .as_str()
                        .and_then(|s| s.split(':').next())
                        .or_else(|| dev.get("source").and_then(Value::as_str))
                        .unwrap_or("")
                        .trim();
                    if !host_dev.is_empty() {
                        let detail = if rules::is_high_risk_host_device(host_dev) {
                            format!("High-risk host device {host_dev} is mapped directly into the service.")
                        } else {
                            format!("Host device {host_dev} is mapped into the service.")
                        };
                        push_finding(
                            out,
                            file,
                            loc.clone(),
                            None,
                            "DG-C014",
                            Severity::High,
                            "Host device mapped into Compose service",
                            &detail,
                            "Remove raw host device mappings unless strictly required and isolate access.",
                        );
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

    fn scan_compose_str(content: &str) -> Result<Vec<Finding>, String> {
        let mut findings = Vec::new();
        scan(Path::new("compose.yml"), content, &mut findings)?;
        Ok(findings)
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
    build:
      context: .
      args:
        DEPLOY_TOKEN: secret_build_token_123
    devices:
      - /dev/sda:/dev/sda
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
  # duckguard:ignore DG-C008, DG-C009, DG-C012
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
    cap_drop:
      - ALL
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
