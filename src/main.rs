mod baseline;
mod compose;
mod discovery;
mod dockerfile;
mod markdown;
mod model;
mod rules;
mod runtime;
mod sarif;
mod scan;

use clap::{Parser, Subcommand, ValueEnum};
use model::{Finding, Report, Severity};
use serde::Serialize;
use std::{collections::HashSet, fs, io::IsTerminal, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(
    name = "DuckGuard",
    version,
    about = "Container configuration security scanner"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a Dockerfile or Compose file, or discover files in a directory
    Scan {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, value_enum, default_value = "text")]
        format: Format,
        #[arg(long, value_enum, default_value = "low")]
        severity: Severity,
        #[arg(long)]
        fail_on_findings: bool,
        /// Rule IDs to ignore (can be passed multiple times or comma-separated)
        #[arg(long = "ignore-rule", value_delimiter = ',')]
        ignore_rules: Vec<String>,
        /// Suppress findings already recorded in a baseline JSON file
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Write current findings to a baseline JSON file
        #[arg(long)]
        write_baseline: Option<PathBuf>,
        /// Disable colored terminal output
        #[arg(long)]
        no_color: bool,
    },
    /// List available checks
    Rules {
        #[arg(long, value_enum, default_value = "text")]
        format: RulesFormat,
    },
    /// Create a starter .duckguardignore file in the target directory
    Init {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Overwrite an existing .duckguardignore file
        #[arg(long)]
        force: bool,
    },
    /// Inspect running containers using the current Docker context
    Runtime {
        #[command(subcommand)]
        command: RuntimeCommand,
    },
}

#[derive(Subcommand)]
enum RuntimeCommand {
    /// Read configuration of running containers
    Scan {
        #[arg(long, value_enum, default_value = "text")]
        format: Format,
        #[arg(long, value_enum, default_value = "low")]
        severity: Severity,
        #[arg(long)]
        fail_on_findings: bool,
        /// Rule IDs to ignore (can be passed multiple times or comma-separated)
        #[arg(long = "ignore-rule", value_delimiter = ',')]
        ignore_rules: Vec<String>,
        /// Filter running containers by name or ID prefix (repeatable)
        #[arg(long = "container", value_delimiter = ',')]
        containers: Vec<String>,
        /// Timeout in seconds for each Docker CLI command
        #[arg(long, default_value_t = 15)]
        timeout_secs: u64,
        /// Suppress findings already recorded in a baseline JSON file
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Write current findings to a baseline JSON file
        #[arg(long)]
        write_baseline: Option<PathBuf>,
        /// Disable colored terminal output
        #[arg(long)]
        no_color: bool,
    },
}

#[derive(Clone, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
    Markdown,
}

#[derive(Clone, ValueEnum)]
enum RulesFormat {
    Text,
    Json,
}

const STARTER_IGNORE: &str = "\
# DuckGuard ignore configuration
# List rule IDs (e.g. DG-D007) or path/glob patterns to exclude from static scans.
#
# Examples:
# DG-D007
# tests/fixtures/
# *.dev.yml
";

fn use_color(no_color: bool) -> bool {
    !no_color && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn format_severity(sev: Severity, color: bool) -> String {
    if !color {
        return format!("[{sev}]");
    }
    let code = match sev {
        Severity::Critical => "1;31",
        Severity::High => "31",
        Severity::Medium => "33",
        Severity::Low => "36",
    };
    format!("\x1b[{code}m[{sev}]\x1b[0m")
}

fn build_ignored_rules(cli_rules: &[String], file_rules: &HashSet<String>) -> HashSet<String> {
    let mut set = file_rules.clone();
    for raw in cli_rules {
        let id = raw.trim().to_ascii_uppercase();
        if id.is_empty() {
            continue;
        }
        if rules::find_rule(&id).is_none() {
            eprintln!("Warning: unknown rule ID '{id}' in --ignore-rule");
        }
        set.insert(id);
    }
    set
}

fn filter_and_sort_findings(
    findings: &mut Vec<Finding>,
    min_severity: Severity,
    ignored_rules: &HashSet<String>,
) {
    findings.retain(|f| {
        f.severity >= min_severity && !ignored_rules.contains(&f.rule_id.to_ascii_uppercase())
    });
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(b.rule_id))
    });
}

fn format_summary_line(
    target_count: usize,
    target_label: &str,
    findings: &[Finding],
    errors: &[String],
) -> String {
    let (crit, high, med, low) = markdown::severity_counts(findings);
    if findings.is_empty() {
        format!(
            "{target_count} {target_label}, 0 finding(s), {} error(s)",
            errors.len()
        )
    } else {
        format!(
            "{target_count} {target_label}, {} finding(s) [{crit} critical, {high} high, {med} medium, {low} low], {} error(s)",
            findings.len(),
            errors.len()
        )
    }
}

fn apply_baseline_options(
    baseline_path: Option<&PathBuf>,
    write_path: Option<&PathBuf>,
    findings: &mut Vec<Finding>,
    errors: &mut Vec<String>,
) {
    if let Some(path) = baseline_path {
        if let Err(e) = baseline::filter_against_baseline(path, findings) {
            errors.push(e);
        }
    }
    if let Some(path) = write_path {
        if errors.is_empty() {
            match baseline::write_baseline(path, findings) {
                Ok(count) => eprintln!("Wrote {count} baseline entry(ies) to {}", path.display()),
                Err(e) => errors.push(e),
            }
        }
    }
}

struct OutputMeta<'a> {
    format: Format,
    header: &'a str,
    target_label: &'a str,
    target_count: usize,
    fail_on_findings: bool,
    no_color: bool,
}

fn emit_report<T: Serialize>(
    meta: OutputMeta<'_>,
    report: &T,
    findings: &[Finding],
    errors: &[String],
) -> ExitCode {
    match meta.format {
        Format::Json => println!(
            "{}",
            serde_json::to_string_pretty(report).expect("serialize report")
        ),
        Format::Sarif => println!(
            "{}",
            serde_json::to_string_pretty(&sarif::to_sarif(findings)).expect("serialize sarif")
        ),
        Format::Markdown => print!(
            "{}",
            markdown::render(
                meta.header,
                meta.target_label,
                meta.target_count,
                findings,
                errors
            )
        ),
        Format::Text => {
            let color = use_color(meta.no_color);
            println!("{}\n", meta.header);
            for f in findings {
                let loc = f
                    .location
                    .as_ref()
                    .map(|s| format!(" · {s}"))
                    .unwrap_or_default();
                println!(
                    "{} {}  {}\n  {}{}\n  {}\n  Fix: {}\n",
                    format_severity(f.severity, color),
                    f.rule_id,
                    f.title,
                    f.file,
                    loc,
                    f.detail,
                    f.recommendation
                );
            }
            for e in errors {
                eprintln!("Error: {e}");
            }
            println!(
                "{}",
                format_summary_line(meta.target_count, meta.target_label, findings, errors)
            );
        }
    }

    if !errors.is_empty() {
        ExitCode::from(2)
    } else if meta.fail_on_findings && !findings.is_empty() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Rules { format } => {
            match format {
                RulesFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rules::RULES).expect("serialize rules")
                    );
                }
                RulesFormat::Text => {
                    for rule in rules::RULES {
                        println!(
                            "{:<8} [{:<8}] [{:<10}] {}",
                            rule.id, rule.severity, rule.category, rule.name
                        );
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Command::Init { path, force } => {
            if !path.is_dir() {
                eprintln!(
                    "Error: {}: target must be an existing directory",
                    path.display()
                );
                return ExitCode::from(2);
            }
            let target = path.join(".duckguardignore");
            if target.exists() && !force {
                eprintln!(
                    "Error: {} already exists (pass --force to overwrite)",
                    target.display()
                );
                return ExitCode::from(2);
            }
            if let Err(e) = fs::write(&target, STARTER_IGNORE) {
                eprintln!("Error: failed to write {}: {e}", target.display());
                return ExitCode::from(2);
            }
            println!("Created {}", target.display());
            ExitCode::SUCCESS
        }
        Command::Runtime {
            command:
                RuntimeCommand::Scan {
                    format,
                    severity,
                    fail_on_findings,
                    ignore_rules,
                    containers,
                    timeout_secs,
                    baseline,
                    write_baseline,
                    no_color,
                },
        } => {
            let (file_ignore, _) =
                discovery::IgnoreConfig::load_for_target(std::path::Path::new("."));
            let ignored_set = build_ignored_rules(&ignore_rules, &file_ignore.ignored_rules);

            let mut report = runtime::scan_with_options(&runtime::RuntimeOptions {
                containers,
                timeout_secs,
            });
            filter_and_sort_findings(&mut report.findings, severity, &ignored_set);
            apply_baseline_options(
                baseline.as_ref(),
                write_baseline.as_ref(),
                &mut report.findings,
                &mut report.errors,
            );

            emit_report(
                OutputMeta {
                    format,
                    header: "DuckGuard — Running Container Configuration",
                    target_label: "container(s)",
                    target_count: report.scanned_containers,
                    fail_on_findings,
                    no_color,
                },
                &report,
                &report.findings,
                &report.errors,
            )
        }
        Command::Scan {
            path,
            format,
            severity,
            fail_on_findings,
            ignore_rules,
            baseline,
            write_baseline,
            no_color,
        } => {
            let (ignore_cfg, mut errors) = discovery::IgnoreConfig::load_for_target(&path);
            let ignored_set = build_ignored_rules(&ignore_rules, &ignore_cfg.ignored_rules);
            let (files, disc_errors) = discovery::discover_with_ignore(&path, &ignore_cfg);
            errors.extend(disc_errors);

            if files.is_empty() && errors.is_empty() {
                errors.push("No supported Dockerfile or Compose files found.".into());
            }
            let mut findings = Vec::new();
            for file in &files {
                if let Err(e) = scan::scan_file(file, &mut findings) {
                    errors.push(format!("{}: {e}", file.display()));
                }
            }
            filter_and_sort_findings(&mut findings, severity, &ignored_set);
            apply_baseline_options(
                baseline.as_ref(),
                write_baseline.as_ref(),
                &mut findings,
                &mut errors,
            );

            let report = Report {
                scanned_files: files.len(),
                findings,
                errors,
            };
            emit_report(
                OutputMeta {
                    format,
                    header: "DuckGuard — Container Security Scanner",
                    target_label: "file(s)",
                    target_count: report.scanned_files,
                    fail_on_findings,
                    no_color,
                },
                &report,
                &report.findings,
                &report.errors,
            )
        }
    }
}
