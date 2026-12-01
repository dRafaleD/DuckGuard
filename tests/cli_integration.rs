use serde_json::Value;
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("duckguard_it_{name}_{}_{}", std::process::id(), n));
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

#[test]
fn rules_json_lists_all_categories() {
    let out = Command::new(bin())
        .args(["rules", "--format", "json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    let arr = parsed.as_array().unwrap();
    assert!(arr.len() >= 36);
    assert!(arr.iter().any(|r| r["id"] == "DG-D010"));
    assert!(arr.iter().any(|r| r["id"] == "DG-C012"));
    assert!(arr.iter().any(|r| r["id"] == "DG-R014"));
}

#[test]
fn scan_cli_json_sarif_ignore_and_exit_codes() {
    let dir = TempDir::new("cli");
    let root = &dir.0;
    fs::write(
        root.join("Dockerfile"),
        "FROM ubuntu:latest\nUSER 1000\nHEALTHCHECK CMD true\n",
    )
    .unwrap();

    // Expect exit code 1 when finding DG-D003 triggers with --fail-on-findings
    let fail_out = Command::new(bin())
        .arg("scan")
        .arg(root)
        .args(["--format", "json", "--fail-on-findings"])
        .output()
        .unwrap();
    assert_eq!(fail_out.status.code(), Some(1));
    let json_report: Value = serde_json::from_slice(&fail_out.stdout).unwrap();
    assert_eq!(json_report["scanned_files"], 1);
    assert_eq!(json_report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(json_report["findings"][0]["rule_id"], "DG-D003");

    // Expect exit code 0 when DG-D003 is suppressed via --ignore-rule
    let ok_out = Command::new(bin())
        .arg("scan")
        .arg(root)
        .args([
            "--format",
            "json",
            "--ignore-rule",
            "DG-D003",
            "--fail-on-findings",
        ])
        .output()
        .unwrap();
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_report: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert!(ok_report["findings"].as_array().unwrap().is_empty());

    // SARIF output
    let sarif_out = Command::new(bin())
        .arg("scan")
        .arg(root)
        .args(["--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(sarif_out.status.code(), Some(0));
    let sarif_doc: Value = serde_json::from_slice(&sarif_out.stdout).unwrap();
    assert_eq!(sarif_doc["version"], "2.1.0");
    assert_eq!(sarif_doc["runs"][0]["results"][0]["ruleId"], "DG-D003");

    // .duckguardignore suppresses rule
    fs::write(root.join(".duckguardignore"), "DG-D003\n").unwrap();
    let ignore_file_out = Command::new(bin())
        .arg("scan")
        .arg(root)
        .args(["--format", "json", "--fail-on-findings"])
        .output()
        .unwrap();
    assert_eq!(ignore_file_out.status.code(), Some(0));

    // Nonexistent path returns exit code 2
    let err_out = Command::new(bin())
        .arg("scan")
        .arg(root.join("does-not-exist"))
        .output()
        .unwrap();
    assert_eq!(err_out.status.code(), Some(2));
}

#[test]
fn markdown_output_sorting_and_init_command() {
    let dir = TempDir::new("md_init");
    let root = &dir.0;

    // init creates .duckguardignore
    let init_ok = Command::new(bin()).arg("init").arg(root).output().unwrap();
    assert_eq!(init_ok.status.code(), Some(0));
    assert!(root.join(".duckguardignore").is_file());

    // second init without --force fails with exit code 2
    let init_dup = Command::new(bin()).arg("init").arg(root).output().unwrap();
    assert_eq!(init_dup.status.code(), Some(2));

    // init --force overwrites cleanly
    let init_force = Command::new(bin())
        .arg("init")
        .arg(root)
        .arg("--force")
        .output()
        .unwrap();
    assert_eq!(init_force.status.code(), Some(0));

    // Create Dockerfile with High (DG-D002) and Low (DG-D003) findings
    fs::write(
        root.join("Dockerfile"),
        "FROM ubuntu:latest\nUSER root\nHEALTHCHECK CMD true\n",
    )
    .unwrap();

    // Verify sorting puts High before Low in JSON
    let json_out = Command::new(bin())
        .arg("scan")
        .arg(root)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert_eq!(findings[0]["severity"], "high");
    assert_eq!(findings[1]["severity"], "low");

    // Verify markdown output
    let md_out = Command::new(bin())
        .arg("scan")
        .arg(root)
        .args(["--format", "markdown", "--fail-on-findings"])
        .output()
        .unwrap();
    assert_eq!(md_out.status.code(), Some(1));
    let md = String::from_utf8_lossy(&md_out.stdout);
    assert!(md.contains("| Severity | Rule | Target | Finding | Recommendation |"));
    assert!(md.contains("`DG-D002`"));
    assert!(md.contains("`DG-D003`"));
}

#[test]
fn static_scan_baseline_suppresses_known_findings() {
    let dir = TempDir::new("static_baseline");
    let root = &dir.0;
    fs::write(
        root.join("Dockerfile"),
        "FROM ubuntu:latest\nUSER 1000\nHEALTHCHECK CMD true\n",
    )
    .unwrap();

    let baseline = root.join("duckguard-baseline.json");
    let write_out = Command::new(bin())
        .arg("scan")
        .arg(root)
        .arg("--write-baseline")
        .arg(&baseline)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(write_out.status.code(), Some(0));
    assert!(baseline.is_file());

    let check_out = Command::new(bin())
        .arg("scan")
        .arg(root)
        .arg("--baseline")
        .arg(&baseline)
        .args(["--format", "json", "--fail-on-findings"])
        .output()
        .unwrap();
    assert_eq!(check_out.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&check_out.stdout).unwrap();
    assert!(report["findings"].as_array().unwrap().is_empty());
}
