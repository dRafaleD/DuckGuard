use crate::{
    model::{Finding, Severity},
    rules,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    io::Read,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const INSPECT_BATCH_SIZE: usize = 32;

#[derive(Debug, Clone)]
pub struct RuntimeOptions {
    pub containers: Vec<String>,
    pub timeout_secs: u64,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            containers: Vec::new(),
            timeout_secs: 15,
        }
    }
}

#[derive(Serialize)]
pub struct RuntimeReport {
    pub scanned_containers: usize,
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
}

fn docker_bin() -> std::ffi::OsString {
    std::env::var_os("DUCKGUARD_DOCKER_BIN")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "docker".into())
}

fn docker(args: &[&str], timeout: Duration) -> Result<String, String> {
    let mut child = Command::new(docker_bin())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Unable to start Docker CLI: {e}"))?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture Docker stdout".to_string())?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "Failed to capture Docker stderr".to_string())?;

    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "Docker command timed out after {}s",
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("Failed waiting for Docker CLI: {e}"));
            }
        }
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    if !status.success() {
        return Err(format!(
            "Docker command failed: {}",
            String::from_utf8_lossy(&stderr_bytes).trim()
        ));
    }
    String::from_utf8(stdout_bytes).map_err(|e| format!("Docker returned invalid UTF-8: {e}"))
}

fn matches_container_filter(id: &str, names: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let id_lower = id.to_ascii_lowercase();
    filters.iter().any(|raw| {
        let f = raw.trim().trim_start_matches('/').to_ascii_lowercase();
        if f.is_empty() {
            return false;
        }
        id_lower.starts_with(&f)
            || names
                .split(',')
                .any(|n| n.trim().trim_start_matches('/').to_ascii_lowercase() == f)
    })
}

pub fn scan_with_options(opts: &RuntimeOptions) -> RuntimeReport {
    let mut report = RuntimeReport {
        scanned_containers: 0,
        findings: Vec::new(),
        errors: Vec::new(),
    };
    let timeout = Duration::from_secs(opts.timeout_secs.max(1));

    let ps_output = match docker(
        &["ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}"],
        timeout,
    ) {
        Ok(out) => out,
        Err(e) => {
            report.errors.push(e);
            return report;
        }
    };

    let mut target_ids = Vec::new();
    for line in ps_output.lines().filter(|s| !s.trim().is_empty()) {
        let (id, names) = line.split_once('\t').unwrap_or((line, ""));
        let id = id.trim();
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            report
                .errors
                .push("Docker returned an invalid container ID".into());
            continue;
        }
        if matches_container_filter(id, names, &opts.containers) {
            target_ids.push(id.to_string());
        }
    }

    if !opts.containers.is_empty() && target_ids.is_empty() && report.errors.is_empty() {
        report
            .errors
            .push("No running containers matched the specified --container filter(s).".into());
        return report;
    }

    for chunk in target_ids.chunks(INSPECT_BATCH_SIZE) {
        let mut args: Vec<&str> = Vec::with_capacity(2 + chunk.len());
        args.push("container");
        args.push("inspect");
        args.extend(chunk.iter().map(String::as_str));

        match docker(&args, timeout)
            .and_then(|s| parse_inspect_array(&s))
            .and_then(|arr| {
                if arr.len() != chunk.len() {
                    return Err("Docker inspect count mismatch".into());
                }
                for container in &arr {
                    inspect(container, &mut report.findings)?;
                    report.scanned_containers += 1;
                }
                Ok(())
            }) {
            Ok(()) => {}
            Err(_) => {
                // Fall back to individual inspection so one vanished/broken container does not drop the batch.
                for id in chunk {
                    let result = docker(&["container", "inspect", id], timeout).and_then(|s| {
                        let arr = parse_inspect_array(&s)?;
                        let container =
                            arr.first().ok_or("Docker inspect returned no container")?;
                        inspect(container, &mut report.findings)
                    });
                    match result {
                        Ok(()) => report.scanned_containers += 1,
                        Err(e) => report.errors.push(format!("Container {}: {e}", &id[..12])),
                    }
                }
            }
        }
    }

    report
}

fn parse_inspect_array(json_str: &str) -> Result<Vec<Value>, String> {
    let value: Value =
        serde_json::from_str(json_str).map_err(|e| format!("Invalid Docker inspect JSON: {e}"))?;
    value
        .as_array()
        .cloned()
        .ok_or_else(|| "Docker inspect returned non-array JSON".to_string())
}

fn add(
    out: &mut Vec<Finding>,
    name: &str,
    id: &'static str,
    severity: Severity,
    title: &'static str,
    detail: String,
    recommendation: &'static str,
) {
    out.push(Finding {
        rule_id: id,
        severity,
        title,
        file: format!("container: {name}"),
        location: None,
        line: None,
        detail,
        recommendation,
    });
}

pub fn inspect(c: &Value, out: &mut Vec<Finding>) -> Result<(), String> {
    let host = c
        .get("HostConfig")
        .filter(|v| v.is_object())
        .ok_or("Missing HostConfig")?;
    let config = c
        .get("Config")
        .filter(|v| v.is_object())
        .ok_or("Missing Config")?;
    let name = c
        .get("Name")
        .and_then(Value::as_str)
        .unwrap_or("<unknown>")
        .trim_start_matches('/');

    if host.get("Privileged").and_then(Value::as_bool) == Some(true) {
        add(
            out,
            name,
            "DG-R001",
            Severity::Critical,
            "Privileged container",
            "The container has broad host privileges.".into(),
            "Disable privileged mode and grant only required permissions.",
        );
    }

    for key in ["NetworkMode", "PidMode", "IpcMode", "UsernsMode"] {
        if host.get(key).and_then(Value::as_str) == Some("host") {
            add(
                out,
                name,
                "DG-R002",
                Severity::High,
                "Host namespace shared",
                format!("{key} is set to host."),
                "Use an isolated namespace where possible.",
            );
        }
    }

    if let Some(mounts) = c.get("Mounts").and_then(Value::as_array) {
        for mount in mounts {
            if mount.get("Type").and_then(Value::as_str) != Some("bind") {
                continue;
            }
            let source = mount.get("Source").and_then(Value::as_str).unwrap_or("");
            if let Some(risk) = rules::classify_sensitive_mount(source) {
                let ro = mount.get("RW").and_then(Value::as_bool) == Some(false);
                let (sev, title) = match risk {
                    rules::MountRisk::DockerSocket => {
                        (Severity::Critical, "Docker socket bind mount")
                    }
                    rules::MountRisk::SensitiveHostPath => {
                        (Severity::High, "Sensitive host bind mount")
                    }
                };
                add(
                    out,
                    name,
                    "DG-R003",
                    sev,
                    title,
                    format!("Host path {source} is mounted; read-only: {ro}."),
                    "Remove the mount or restrict access to the minimum required.",
                );
            }
        }
    }

    if let Some(caps) = host.get("CapAdd").and_then(Value::as_array) {
        for cap in caps.iter().filter_map(Value::as_str) {
            if let Some(norm) = rules::normalize_dangerous_capability(cap) {
                add(
                    out,
                    name,
                    "DG-R004",
                    Severity::High,
                    "Powerful capability added",
                    format!("{norm} is explicitly granted."),
                    "Remove unnecessary capabilities.",
                );
            }
        }
    }

    if let Some(ports) = c
        .pointer("/NetworkSettings/Ports")
        .and_then(Value::as_object)
    {
        for (port, bindings) in ports {
            if let Some(bindings) = bindings.as_array() {
                for binding in bindings {
                    let ip = binding.get("HostIp").and_then(Value::as_str).unwrap_or("");
                    if matches!(ip, "" | "0.0.0.0" | "::") {
                        add(
                            out,
                            name,
                            "DG-R005",
                            Severity::Medium,
                            "Port published on all interfaces",
                            format!("Container port {port} is published on {ip}; reachability depends on network and firewall settings."),
                            "Bind to a specific interface when external access is unnecessary.",
                        );
                    }
                }
            }
        }
    }

    if let Some(user) = config.get("User").and_then(Value::as_str) {
        if matches!(user.split(':').next(), Some("" | "root" | "0")) {
            add(
                out,
                name,
                "DG-R006",
                Severity::Medium,
                "Docker default user is root or unspecified",
                "Docker's configured startup user is root or unspecified. Entrypoints may change user; running process identities were not inspected. User namespace remapping may affect host-side identity.".into(),
                "Check the image and running process identities, and configure a non-root user when compatible.",
            );
        }
    }

    if host.get("ReadonlyRootfs").and_then(Value::as_bool) == Some(false) {
        add(
            out,
            name,
            "DG-R007",
            Severity::Low,
            "Writable root filesystem",
            "The container root filesystem is writable.".into(),
            "Use a read-only root filesystem where compatible.",
        );
    }

    if host.get("Memory").and_then(Value::as_i64) == Some(0) {
        add(
            out,
            name,
            "DG-R008",
            Severity::Low,
            "No container memory limit",
            "No explicit Docker memory limit is configured; host or parent cgroup limits may still apply.".into(),
            "Set a suitable memory limit.",
        );
    }

    let nano = host.get("NanoCpus").and_then(Value::as_i64);
    let quota = host.get("CpuQuota").and_then(Value::as_i64);
    if nano == Some(0) && quota.is_some_and(|v| v <= 0) {
        add(
            out,
            name,
            "DG-R009",
            Severity::Low,
            "No container CPU quota",
            "No explicit Docker CPU quota is configured; host or parent cgroup limits may still apply.".into(),
            "Set an appropriate CPU limit where needed.",
        );
    }

    if let Some(opts) = host.get("SecurityOpt").and_then(Value::as_array) {
        for opt in opts.iter().filter_map(Value::as_str) {
            if let Some(label) = rules::classify_insecure_security_opt(opt) {
                add(
                    out,
                    name,
                    "DG-R010",
                    Severity::High,
                    "Insecure SecurityOpt configuration",
                    format!("SecurityOpt sets {label}, weakening container isolation."),
                    "Remove unconfined/disabled security options and enable no-new-privileges.",
                );
            }
        }
    }

    let pids_limit = host.get("PidsLimit").and_then(Value::as_i64);
    if pids_limit.is_none_or(|v| v <= 0) {
        add(
            out,
            name,
            "DG-R011",
            Severity::Low,
            "No container PIDs limit",
            "No explicit PidsLimit is configured to limit process creation inside the container."
                .into(),
            "Configure --pids-limit to guard against fork bombs.",
        );
    }

    if let Some(env_list) = config.get("Env").and_then(Value::as_array) {
        for item in env_list.iter().filter_map(Value::as_str) {
            if let Some((key, val)) = item.split_once('=') {
                if rules::is_sensitive_env_key(key) && rules::is_hardcoded_secret_value(val) {
                    add(
                        out,
                        name,
                        "DG-R012",
                        Severity::Medium,
                        "Potential credential in container environment",
                        format!("Environment variable {key} is populated in container Config.Env."),
                        "Prefer mounted secrets (e.g. Docker secrets) over plain environment variables.",
                    );
                }
            }
        }
    }

    let drops_all = host
        .get("CapDrop")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().filter_map(Value::as_str).any(|c| {
                let norm = c.trim().to_ascii_uppercase();
                norm == "ALL" || norm == "CAP_ALL"
            })
        });
    if !drops_all {
        add(
            out,
            name,
            "DG-R013",
            Severity::Medium,
            "Container does not drop ALL capabilities",
            "HostConfig.CapDrop does not include ALL; default capabilities remain enabled.".into(),
            "Run the container with --cap-drop=ALL and add only needed capabilities.",
        );
    }

    if host.get("OomKillDisable").and_then(Value::as_bool) == Some(true) {
        add(
            out,
            name,
            "DG-R014",
            Severity::Low,
            "OOM killer disabled for container",
            "HostConfig.OomKillDisable is true, risking host memory exhaustion.".into(),
            "Do not disable the OOM killer; set an explicit memory limit instead.",
        );
    }

    if let Some(devices) = host.get("Devices").and_then(Value::as_array) {
        for dev in devices {
            let host_dev = dev
                .get("PathOnHost")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !host_dev.is_empty() {
                let detail = if rules::is_high_risk_host_device(host_dev) {
                    format!("High-risk host device {host_dev} is mapped via HostConfig.Devices.")
                } else {
                    format!("Host device {host_dev} is mapped via HostConfig.Devices.")
                };
                add(
                    out,
                    name,
                    "DG-R015",
                    Severity::High,
                    "Host device mapped into container",
                    detail,
                    "Remove unnecessary host device pass-throughs.",
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RuleCategory;
    use serde_json::json;

    #[test]
    fn detects_all_runtime_rules_without_leaking_secrets() {
        let c = json!({
            "Name": "/web",
            "Config": {
                "User": "0",
                "Env": [
                    "APP_ENV=production",
                    "DB_PASSWORD=super_secret_value_123"
                ]
            },
            "HostConfig": {
                "Privileged": true,
                "NetworkMode": "host",
                "UsernsMode": "host",
                "ReadonlyRootfs": false,
                "Memory": 0,
                "NanoCpus": 0,
                "CpuQuota": 0,
                "PidsLimit": 0,
                "OomKillDisable": true,
                "Devices": [{"PathOnHost": "/dev/mem", "PathInContainer": "/dev/mem"}],
                "CapAdd": ["CAP_SYS_ADMIN", "net_admin"],
                "SecurityOpt": ["seccomp=unconfined"]
            },
            "Mounts": [
                {"Type": "bind", "Source": "/var/run/docker.sock", "RW": true}
            ],
            "NetworkSettings": {
                "Ports": {
                    "80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}],
                    "81/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8181"}]
                }
            }
        });
        let mut findings = vec![];
        inspect(&c, &mut findings).unwrap();

        for rule in rules::RULES
            .iter()
            .filter(|r| r.category == RuleCategory::Runtime)
        {
            assert!(
                findings.iter().any(|f| f.rule_id == rule.id),
                "missing runtime rule {}",
                rule.id
            );
        }
        assert_eq!(
            findings.iter().filter(|f| f.rule_id == "DG-R005").count(),
            1
        );
        assert_eq!(
            findings.iter().filter(|f| f.rule_id == "DG-R004").count(),
            2
        );
        let env_finding = findings.iter().find(|f| f.rule_id == "DG-R012").unwrap();
        assert!(env_finding.detail.contains("DB_PASSWORD"));
        assert!(!env_finding.detail.contains("super_secret_value_123"));
    }

    #[test]
    fn hardened_container_has_zero_findings() {
        let c = json!({
            "Name": "/hardened",
            "Config": {
                "User": "10001:10001",
                "Env": ["PORT=8080", "DB_PASSWORD_FILE=/run/secrets/db_pass"]
            },
            "HostConfig": {
                "Privileged": false,
                "NetworkMode": "bridge",
                "PidMode": "",
                "IpcMode": "private",
                "UsernsMode": "",
                "ReadonlyRootfs": true,
                "Memory": 268435456,
                "NanoCpus": 500000000,
                "CpuQuota": 0,
                "PidsLimit": 128,
                "OomKillDisable": false,
                "CapDrop": ["ALL"],
                "CapAdd": [],
                "SecurityOpt": ["no-new-privileges:true"]
            },
            "Mounts": [
                {"Type": "bind", "Source": "/etc/localtime", "RW": false}
            ],
            "NetworkSettings": {
                "Ports": {
                    "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]
                }
            }
        });
        let mut findings = vec![];
        inspect(&c, &mut findings).unwrap();
        assert!(
            findings.is_empty(),
            "unexpected findings: {:?}",
            findings.iter().map(|f| f.rule_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn rejects_incomplete_inspect() {
        assert!(inspect(&json!({}), &mut vec![]).is_err());
    }

    #[test]
    fn filters_containers_by_name_or_id_prefix() {
        let id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(matches_container_filter(id, "api,web", &["web".into()]));
        assert!(matches_container_filter(id, "/web", &["/web".into()]));
        assert!(matches_container_filter(
            id,
            "web",
            &["0123456789ab".into()]
        ));
        assert!(!matches_container_filter(id, "web", &["db".into()]));
    }
}
