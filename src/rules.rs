use crate::model::{RuleCategory, RuleMeta, Severity};

/// Complete catalog of DuckGuard static and runtime security checks.
pub const RULES: &[RuleMeta] = &[
    // Dockerfile checks
    RuleMeta {
        id: "DG-D001",
        severity: Severity::Medium,
        category: RuleCategory::Dockerfile,
        name: "Dockerfile final stage user is unspecified",
        description: "The final build stage does not declare a USER instruction, so the runtime user depends on the base image.",
    },
    RuleMeta {
        id: "DG-D002",
        severity: Severity::High,
        category: RuleCategory::Dockerfile,
        name: "Dockerfile final stage runs as root",
        description: "The final USER instruction explicitly selects root (or UID 0).",
    },
    RuleMeta {
        id: "DG-D003",
        severity: Severity::Low,
        category: RuleCategory::Dockerfile,
        name: "Base image uses latest or no tag",
        description: "A FROM instruction references an image without a version tag/digest or with the mutable :latest tag.",
    },
    RuleMeta {
        id: "DG-D004",
        severity: Severity::High,
        category: RuleCategory::Dockerfile,
        name: "Potential hardcoded secret in ENV or ARG",
        description: "An ENV or ARG instruction assigns a literal value to a variable name commonly used for secrets or credentials.",
    },
    RuleMeta {
        id: "DG-D005",
        severity: Severity::Low,
        category: RuleCategory::Dockerfile,
        name: "ADD instruction used instead of COPY",
        description: "ADD supports remote URLs and automatic archive extraction; COPY is safer and more explicit when copying local files.",
    },
    RuleMeta {
        id: "DG-D006",
        severity: Severity::Medium,
        category: RuleCategory::Dockerfile,
        name: "Remote script piped directly to shell",
        description: "A RUN instruction downloads content with curl or wget and pipes it directly into a shell interpreter.",
    },
    RuleMeta {
        id: "DG-D007",
        severity: Severity::Low,
        category: RuleCategory::Dockerfile,
        name: "Final stage has no HEALTHCHECK",
        description: "The final Dockerfile stage does not define a HEALTHCHECK instruction.",
    },
    RuleMeta {
        id: "DG-D008",
        severity: Severity::Medium,
        category: RuleCategory::Dockerfile,
        name: "Sensitive remote administration port exposed",
        description: "The Dockerfile exposes a remote access port (SSH, Telnet, RDP, or VNC).",
    },
    RuleMeta {
        id: "DG-D009",
        severity: Severity::Low,
        category: RuleCategory::Dockerfile,
        name: "sudo used inside RUN instruction",
        description: "Using sudo inside a container build can introduce setuid privilege-escalation risks.",
    },
    RuleMeta {
        id: "DG-D010",
        severity: Severity::Medium,
        category: RuleCategory::Dockerfile,
        name: "World-writable or setuid/setgid chmod in RUN",
        description: "Setting 777, a+rwx, or setuid/setgid bits inside an image weakens file permission boundaries.",
    },
    // Compose checks
    RuleMeta {
        id: "DG-C001",
        severity: Severity::Critical,
        category: RuleCategory::Compose,
        name: "Privileged service",
        description: "The service runs with privileged: true, granting broad host privileges.",
    },
    RuleMeta {
        id: "DG-C002",
        severity: Severity::High,
        category: RuleCategory::Compose,
        name: "Host namespace shared",
        description: "The service shares the host network, PID, IPC, or user namespace.",
    },
    RuleMeta {
        id: "DG-C003",
        severity: Severity::Critical,
        category: RuleCategory::Compose,
        name: "Docker socket or sensitive host mount",
        description: "The service bind-mounts the Docker socket or a sensitive host directory/file.",
    },
    RuleMeta {
        id: "DG-C004",
        severity: Severity::High,
        category: RuleCategory::Compose,
        name: "Dangerous capability added",
        description: "The service grants a powerful Linux capability via cap_add.",
    },
    RuleMeta {
        id: "DG-C005",
        severity: Severity::Medium,
        category: RuleCategory::Compose,
        name: "Port published on all interfaces",
        description: "A container port is bound to all host interfaces (0.0.0.0 or ::).",
    },
    RuleMeta {
        id: "DG-C006",
        severity: Severity::High,
        category: RuleCategory::Compose,
        name: "Service explicitly runs as root",
        description: "The Compose service user property explicitly selects root or UID 0.",
    },
    RuleMeta {
        id: "DG-C007",
        severity: Severity::High,
        category: RuleCategory::Compose,
        name: "Insecure security_opt configuration",
        description: "The service disables seccomp, AppArmor, SELinux labeling, or no-new-privileges.",
    },
    RuleMeta {
        id: "DG-C008",
        severity: Severity::Low,
        category: RuleCategory::Compose,
        name: "Writable service root filesystem",
        description: "The service does not set read_only: true on its root filesystem.",
    },
    RuleMeta {
        id: "DG-C009",
        severity: Severity::Low,
        category: RuleCategory::Compose,
        name: "Missing memory or CPU resource limits",
        description: "The service does not define explicit memory or CPU limits.",
    },
    RuleMeta {
        id: "DG-C010",
        severity: Severity::Low,
        category: RuleCategory::Compose,
        name: "Service image uses latest or no tag",
        description: "The service image does not specify a pinned tag or digest.",
    },
    RuleMeta {
        id: "DG-C011",
        severity: Severity::High,
        category: RuleCategory::Compose,
        name: "Potential hardcoded secret in environment",
        description: "A Compose environment entry assigns a literal value to a credential-like variable name.",
    },
    RuleMeta {
        id: "DG-C012",
        severity: Severity::Medium,
        category: RuleCategory::Compose,
        name: "Capabilities are not dropped with cap_drop: [ALL]",
        description: "The service does not explicitly drop all default Linux capabilities before adding only required ones.",
    },
    RuleMeta {
        id: "DG-C013",
        severity: Severity::High,
        category: RuleCategory::Compose,
        name: "Potential hardcoded secret in Compose build args",
        description: "A Compose build.args entry assigns a literal value to a credential-like variable name.",
    },
    RuleMeta {
        id: "DG-C014",
        severity: Severity::High,
        category: RuleCategory::Compose,
        name: "Host device mapped into Compose service",
        description: "The service exposes a host device node via devices, weakening device isolation.",
    },
    // Runtime checks
    RuleMeta {
        id: "DG-R001",
        severity: Severity::Critical,
        category: RuleCategory::Runtime,
        name: "Privileged container",
        description: "The running container has Privileged mode enabled.",
    },
    RuleMeta {
        id: "DG-R002",
        severity: Severity::High,
        category: RuleCategory::Runtime,
        name: "Host namespace shared",
        description: "The container shares the host network, PID, IPC, or user namespace.",
    },
    RuleMeta {
        id: "DG-R003",
        severity: Severity::Critical,
        category: RuleCategory::Runtime,
        name: "Docker socket or sensitive host mount",
        description: "The container bind-mounts the Docker socket or a sensitive host path.",
    },
    RuleMeta {
        id: "DG-R004",
        severity: Severity::High,
        category: RuleCategory::Runtime,
        name: "Powerful capability added",
        description: "The container explicitly grants a dangerous Linux capability.",
    },
    RuleMeta {
        id: "DG-R005",
        severity: Severity::Medium,
        category: RuleCategory::Runtime,
        name: "Port published on all interfaces",
        description: "A published port is bound to 0.0.0.0, ::, or an empty host IP.",
    },
    RuleMeta {
        id: "DG-R006",
        severity: Severity::Medium,
        category: RuleCategory::Runtime,
        name: "Docker default user is root or unspecified",
        description: "Docker's configured startup user is root or empty.",
    },
    RuleMeta {
        id: "DG-R007",
        severity: Severity::Low,
        category: RuleCategory::Runtime,
        name: "Writable container root filesystem",
        description: "The container root filesystem is not mounted read-only.",
    },
    RuleMeta {
        id: "DG-R008",
        severity: Severity::Low,
        category: RuleCategory::Runtime,
        name: "No memory limit",
        description: "The container has no explicit Docker memory limit configured.",
    },
    RuleMeta {
        id: "DG-R009",
        severity: Severity::Low,
        category: RuleCategory::Runtime,
        name: "No CPU limit",
        description: "The container has no explicit Docker CPU quota configured.",
    },
    RuleMeta {
        id: "DG-R010",
        severity: Severity::High,
        category: RuleCategory::Runtime,
        name: "Insecure SecurityOpt configuration",
        description: "The container disables seccomp, AppArmor, SELinux labels, or allows privilege escalation.",
    },
    RuleMeta {
        id: "DG-R011",
        severity: Severity::Low,
        category: RuleCategory::Runtime,
        name: "No container PIDs limit",
        description: "The container has no explicit PidsLimit configured to guard against fork bombs.",
    },
    RuleMeta {
        id: "DG-R012",
        severity: Severity::Medium,
        category: RuleCategory::Runtime,
        name: "Potential credential in container environment",
        description: "The container environment defines a credential-like variable name with a non-empty value.",
    },
    RuleMeta {
        id: "DG-R013",
        severity: Severity::Medium,
        category: RuleCategory::Runtime,
        name: "Container does not drop ALL capabilities",
        description: "HostConfig.CapDrop does not include ALL, leaving default Linux capabilities enabled.",
    },
    RuleMeta {
        id: "DG-R014",
        severity: Severity::Low,
        category: RuleCategory::Runtime,
        name: "OOM killer disabled for container",
        description: "HostConfig.OomKillDisable is enabled, which may allow the container to exhaust host memory.",
    },
    RuleMeta {
        id: "DG-R015",
        severity: Severity::High,
        category: RuleCategory::Runtime,
        name: "Host device mapped into container",
        description: "HostConfig.Devices maps a host device node into the running container.",
    },
];

pub fn find_rule(id: &str) -> Option<&'static RuleMeta> {
    RULES.iter().find(|r| r.id.eq_ignore_ascii_case(id))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountRisk {
    DockerSocket,
    SensitiveHostPath,
}

/// Classifies sensitive host bind-mount sources shared across Compose and runtime checks.
pub fn classify_sensitive_mount(source: &str) -> Option<MountRisk> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.replace('\\', "/");
    let clean = if normalized.len() > 1 {
        normalized.trim_end_matches('/')
    } else {
        normalized.as_str()
    };

    if clean == "/var/run/docker.sock"
        || clean == "/run/docker.sock"
        || clean.ends_with("/docker.sock")
        || clean == "//./pipe/docker_engine"
    {
        return Some(MountRisk::DockerSocket);
    }

    if matches!(
        clean,
        "/" | "/etc"
            | "/etc/shadow"
            | "/etc/passwd"
            | "/etc/sudoers"
            | "/proc"
            | "/sys"
            | "/dev"
            | "/boot"
            | "/root"
            | "/var/run"
            | "/run"
    ) {
        return Some(MountRisk::SensitiveHostPath);
    }

    None
}

/// Normalizes a Linux capability name and returns it if considered high-risk when added.
pub fn normalize_dangerous_capability(cap: &str) -> Option<String> {
    let normalized = cap.trim().to_ascii_uppercase();
    let bare = normalized.strip_prefix("CAP_").unwrap_or(&normalized);
    if matches!(
        bare,
        "ALL"
            | "SYS_ADMIN"
            | "SYS_PTRACE"
            | "NET_ADMIN"
            | "SYS_MODULE"
            | "SYS_RAWIO"
            | "DAC_OVERRIDE"
            | "DAC_READ_SEARCH"
    ) {
        Some(bare.to_string())
    } else {
        None
    }
}

/// Returns a short label if a security_opt / SecurityOpt string weakens isolation.
pub fn classify_insecure_security_opt(opt: &str) -> Option<&'static str> {
    let normalized = opt.trim().to_ascii_lowercase().replace(' ', "");
    if normalized == "seccomp:unconfined" || normalized == "seccomp=unconfined" {
        Some("seccomp=unconfined")
    } else if normalized == "apparmor:unconfined" || normalized == "apparmor=unconfined" {
        Some("apparmor=unconfined")
    } else if normalized == "label:disable" || normalized == "label=disable" {
        Some("label=disable")
    } else if normalized == "no-new-privileges:false" || normalized == "no-new-privileges=false" {
        Some("no-new-privileges=false")
    } else {
        None
    }
}

/// Checks whether an environment/ARG key name looks like it may hold a secret.
pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if upper.is_empty()
        || upper.ends_with("_FILE")
        || upper.ends_with("_PATH")
        || upper.ends_with("_DIR")
        || upper.ends_with("_URL")
        || upper.ends_with("_HOST")
        || upper.ends_with("_PORT")
        || upper.ends_with("_USER")
        || upper.ends_with("_USERNAME")
        || upper == "PUBLIC_KEY"
    {
        return false;
    }

    const EXACT_OR_SUFFIX: &[&str] = &[
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "SECRET_KEY",
        "PRIVATE_KEY",
        "AUTH_TOKEN",
        "ACCESS_TOKEN",
        "REFRESH_TOKEN",
        "JWT_SECRET",
        "DB_PASS",
        "TOKEN",
    ];

    EXACT_OR_SUFFIX
        .iter()
        .any(|pat| upper == *pat || upper.ends_with(&format!("_{pat}")))
        || upper.contains("SECRET_ACCESS_KEY")
        || upper.contains("PASSWORD")
}

/// Returns true when a value is a non-empty literal (not empty and not an unresolved variable reference).
pub fn is_hardcoded_secret_value(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if trimmed.is_empty() {
        return false;
    }
    // Variable expansions (e.g. $DB_PASS or ${DB_PASS}) are not hardcoded literals.
    if trimmed.starts_with('$') {
        return false;
    }
    true
}

/// Checks whether a container image reference lacks a tag or uses `:latest`.
pub fn is_unpinned_image(image: &str) -> bool {
    let image = image.trim();
    if image.is_empty() || image == "scratch" || image.contains('$') || image.contains('@') {
        return false;
    }
    let last = image.rsplit('/').next().unwrap_or(image);
    !last.contains(':') || last.ends_with(":latest")
}

/// Checks whether a mapped host device path is particularly dangerous (raw memory/disks).
pub fn is_high_risk_host_device(path: &str) -> bool {
    let norm = path.trim().to_ascii_lowercase();
    matches!(norm.as_str(), "/dev/mem" | "/dev/kmem" | "/dev/port")
        || norm.starts_with("/dev/sd")
        || norm.starts_with("/dev/nvme")
        || norm.starts_with("/dev/vd")
        || norm.starts_with("/dev/xvd")
        || norm.starts_with("/dev/disk")
}
