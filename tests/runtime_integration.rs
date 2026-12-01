use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

const INSECURE_ID: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const HARDENED_ID: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const VANISHED_ID: &str = "3333333333333333333333333333333333333333333333333333333333333333";

struct TempDir(PathBuf);
impl TempDir {
    fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("duckguard_rt_{name}_{}_{}", std::process::id(), n));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_duckguard")
}

fn path_with_shim(shim_dir: &Path) -> std::ffi::OsString {
    let existing = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![shim_dir.to_path_buf()];
    paths.extend(std::env::split_paths(&existing));
    std::env::join_paths(paths).unwrap()
}

fn install_fake_docker_shim(dir: &Path, slow_ps: bool) {
    if slow_ps {
        fs::write(dir.join("slow_ps"), "").unwrap();
    }

    #[cfg(windows)]
    {
        let src = r#"use std::{env, fs, process, thread, time::Duration};
fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let dir = env::current_exe().unwrap().parent().unwrap().to_path_buf();
    if args.first().map(String::as_str) == Some("ps") {
        if dir.join("slow_ps").exists() {
            thread::sleep(Duration::from_secs(3));
        }
        match fs::read_to_string(dir.join("ps.txt")) {
            Ok(s) => { print!("{s}"); }
            Err(e) => { eprintln!("{e}"); process::exit(1); }
        }
        return;
    }
    if args.get(0).map(String::as_str) == Some("container")
        && args.get(1).map(String::as_str) == Some("inspect")
    {
        let target = if args.len() == 3 {
            dir.join(format!("inspect_{}.json", args[2]))
        } else {
            dir.join("inspect_batch.json")
        };
        match fs::read_to_string(target) {
            Ok(s) => { print!("{s}"); }
            Err(_) => {
                eprintln!("Error: container inspect failed");
                process::exit(1);
            }
        }
        return;
    }
    process::exit(1);
}
"#;
        let rs_path = dir.join("fake_docker.rs");
        let exe_path = dir.join("docker.exe");
        fs::write(&rs_path, src).unwrap();
        let rustc = env!("CARGO").replace("cargo.exe", "rustc.exe");
        let rustc_bin = if Path::new(&rustc).exists() {
            rustc
        } else {
            "rustc".to_string()
        };
        let status = Command::new(rustc_bin)
            .arg(&rs_path)
            .arg("-o")
            .arg(&exe_path)
            .status()
            .unwrap();
        assert!(status.success(), "failed to compile fake docker.exe shim");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = "#!/bin/sh\ndir=$(dirname \"$0\")\nif [ \"$1\" = \"ps\" ]; then\n  if [ -f \"$dir/slow_ps\" ]; then sleep 3; fi\n  cat \"$dir/ps.txt\"; exit 0\nfi\nif [ \"$1\" = \"container\" ] && [ \"$2\" = \"inspect\" ]; then\n  if [ \"$#\" -eq 3 ]; then\n    if [ -f \"$dir/inspect_$3.json\" ]; then cat \"$dir/inspect_$3.json\"; exit 0; fi\n    echo \"Error: No such container: $3\" >&2; exit 1\n  fi\n  if [ -f \"$dir/inspect_batch.json\" ]; then cat \"$dir/inspect_batch.json\"; exit 0; fi\n  echo \"Error: batch inspect failed\" >&2; exit 1\nfi\nexit 1\n";
        let p = dir.join("docker");
        fs::write(&p, script).unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
    }
}

fn insecure_container_json() -> Value {
    json!({
        "Id": INSECURE_ID,
        "Name": "/fake-insecure-web",
        "Config": {
            "User": "0",
            "Env": ["DB_PASSWORD=fake_secret_dont_leak"]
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
            "CapAdd": ["CAP_SYS_ADMIN"],
            "SecurityOpt": ["seccomp=unconfined"]
        },
        "Mounts": [
            {"Type": "bind", "Source": "/var/run/docker.sock", "RW": true}
        ],
        "NetworkSettings": {
            "Ports": {
                "80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]
            }
        }
    })
}

fn hardened_container_json() -> Value {
    json!({
        "Id": HARDENED_ID,
        "Name": "/fake-hardened-api",
        "Config": {
            "User": "10001:10001",
            "Env": ["PORT=8080"]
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
        "Mounts": [],
        "NetworkSettings": {
            "Ports": {
                "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]
            }
        }
    })
}

#[test]
fn runtime_scan_against_fake_containers_and_baseline() {
    let dir = TempDir::new("fake_containers");
    let root = &dir.0;
    install_fake_docker_shim(root, false);

    fs::write(
        root.join("ps.txt"),
        format!("{INSECURE_ID}\tfake-insecure-web\n{HARDENED_ID}\tfake-hardened-api\n"),
    )
    .unwrap();
    fs::write(
        root.join("inspect_batch.json"),
        serde_json::to_string(&json!([
            insecure_container_json(),
            hardened_container_json()
        ]))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        root.join(format!("inspect_{HARDENED_ID}.json")),
        serde_json::to_string(&json!([hardened_container_json()])).unwrap(),
    )
    .unwrap();

    let path_env = path_with_shim(root);

    // Full scan across both fake containers
    let out = Command::new(bin())
        .env("PATH", &path_env)
        .args(["runtime", "scan", "--format", "json", "--fail-on-findings"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["scanned_containers"], 2);
    assert!(report["errors"].as_array().unwrap().is_empty());
    let findings = report["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule_id"] == "DG-R001"));
    assert!(findings.iter().any(|f| f["rule_id"] == "DG-R015"));
    for f in findings {
        assert_eq!(f["file"], "container: fake-insecure-web");
        assert!(!f["detail"]
            .as_str()
            .unwrap()
            .contains("fake_secret_dont_leak"));
    }

    // Filter to hardened container only -> 0 findings, exit code 0
    let filtered = Command::new(bin())
        .env("PATH", &path_env)
        .args([
            "runtime",
            "scan",
            "--container",
            "fake-hardened-api",
            "--format",
            "json",
            "--fail-on-findings",
        ])
        .output()
        .unwrap();
    assert_eq!(filtered.status.code(), Some(0));
    let filtered_report: Value = serde_json::from_slice(&filtered.stdout).unwrap();
    assert_eq!(filtered_report["scanned_containers"], 1);
    assert!(filtered_report["findings"].as_array().unwrap().is_empty());

    // Baseline write & suppress on runtime scan
    let baseline_file = root.join("runtime-baseline.json");
    let write_base = Command::new(bin())
        .env("PATH", &path_env)
        .arg("runtime")
        .arg("scan")
        .arg("--write-baseline")
        .arg(&baseline_file)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(write_base.status.code(), Some(0));
    assert!(baseline_file.is_file());

    let after_base = Command::new(bin())
        .env("PATH", &path_env)
        .arg("runtime")
        .arg("scan")
        .arg("--baseline")
        .arg(&baseline_file)
        .args(["--format", "markdown", "--fail-on-findings"])
        .output()
        .unwrap();
    assert_eq!(after_base.status.code(), Some(0));
    let md = String::from_utf8_lossy(&after_base.stdout);
    assert!(md.contains("No security findings detected."));
}

#[test]
fn runtime_scan_falls_back_when_container_vanishes_and_enforces_timeout() {
    let dir = TempDir::new("fallback");
    let root = &dir.0;
    install_fake_docker_shim(root, false);

    // No inspect_batch.json -> batch fails, falls back to individual inspect.
    // HARDENED_ID succeeds, VANISHED_ID fails -> scanned_containers == 1, errors == 1, exit code == 2.
    fs::write(
        root.join("ps.txt"),
        format!("{HARDENED_ID}\tfake-hardened-api\n{VANISHED_ID}\tfake-vanished\n"),
    )
    .unwrap();
    fs::write(
        root.join(format!("inspect_{HARDENED_ID}.json")),
        serde_json::to_string(&json!([hardened_container_json()])).unwrap(),
    )
    .unwrap();

    let out = Command::new(bin())
        .env("PATH", path_with_shim(root))
        .args(["runtime", "scan", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["scanned_containers"], 1);
    assert_eq!(report["errors"].as_array().unwrap().len(), 1);

    // Timeout test
    let slow_dir = TempDir::new("timeout");
    install_fake_docker_shim(&slow_dir.0, true);
    let timeout_out = Command::new(bin())
        .env("PATH", path_with_shim(&slow_dir.0))
        .args(["runtime", "scan", "--timeout-secs", "1", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(timeout_out.status.code(), Some(2));
    let timeout_report: Value = serde_json::from_slice(&timeout_out.stdout).unwrap();
    let err_msg = timeout_report["errors"][0].as_str().unwrap();
    assert!(err_msg.contains("timed out"), "unexpected error: {err_msg}");
}
