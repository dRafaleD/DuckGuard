mod compose;
mod discovery;
mod dockerfile;
mod model;
mod rules;
mod runtime;
mod sarif;
mod scan;

use clap::{Parser, Subcommand, ValueEnum};
use model::{Finding, Report, Severity};
use std::{collections::HashSet, io::IsTerminal, path::PathBuf, process::ExitCode};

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
        /// Disable colored terminal output
        #[arg(long)]
        no_color: bool,
    },
    /// List available checks
    Rules {
        #[arg(long, value_enum, default_value = "text")]
        format: RulesFormat,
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
}

#[derive(Clone, ValueEnum)]
enum RulesFormat {
    Text,
    Json,
}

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

fn filter_findings(
    findings: &mut Vec<Finding>,
    min_severity: Severity,
    ignored_rules: &HashSet<String>,
) {
    findings.retain(|f| {
        f.severity >= min_severity && !ignored_rules.contains(&f.rule_id.to_ascii_uppercase())
    });
}

fn print_findings_text(
    header: &str,
    findings: &[Finding],
    errors: &[String],
    summary: String,
    color: bool,
) {
    println!("{header}\n");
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
    println!("{summary}");
}

fn exit_code(errors: &[String], findings: &[Finding], fail_on_findings: bool) -> ExitCode {
    if !errors.is_empty() {
        ExitCode::from(2)
    } else if fail_on_findings && !findings.is_empty() {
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
        Command::Runtime {
            command:
                RuntimeCommand::Scan {
                    format,
                    severity,
                    fail_on_findings,
                    ignore_rules,
                    containers,
                    timeout_secs,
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
            filter_findings(&mut report.findings, severity, &ignored_set);

            match format {
                Format::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("serialize report")
                ),
                Format::Sarif => println!(
                    "{}",
                    serde_json::to_string_pretty(&sarif::to_sarif(&report.findings))
                        .expect("serialize sarif")
                ),
                Format::Text => {
                    let summary = format!(
                        "{} container(s), {} finding(s), {} error(s)",
                        report.scanned_containers,
                        report.findings.len(),
                        report.errors.len()
                    );
                    print_findings_text(
                        "DuckGuard — Running Container Configuration",
                        &report.findings,
                        &report.errors,
                        summary,
                        use_color(no_color),
                    );
                }
            }
            exit_code(&report.errors, &report.findings, fail_on_findings)
        }
        Command::Scan {
            path,
            format,
            severity,
            fail_on_findings,
            ignore_rules,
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
            filter_findings(&mut findings, severity, &ignored_set);

            let report = Report {
                scanned_files: files.len(),
                findings,
                errors,
            };
            match format {
                Format::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("serialize report")
                ),
                Format::Sarif => println!(
                    "{}",
                    serde_json::to_string_pretty(&sarif::to_sarif(&report.findings))
                        .expect("serialize sarif")
                ),
                Format::Text => {
                    let summary = format!(
                        "{} file(s), {} finding(s), {} error(s)",
                        report.scanned_files,
                        report.findings.len(),
                        report.errors.len()
                    );
                    print_findings_text(
                        "DuckGuard — Container Security Scanner",
                        &report.findings,
                        &report.errors,
                        summary,
                        use_color(no_color),
                    );
                }
            }
            exit_code(&report.errors, &report.findings, fail_on_findings)
        }
    }
}
