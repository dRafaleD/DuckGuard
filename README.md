# DuckGuard

[![Build and package](https://github.com/dRafaleD/DuckGuard/actions/workflows/build.yml/badge.svg)](https://github.com/dRafaleD/DuckGuard/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Inspect container configuration before deployment and while containers are running.**

DuckGuard is a Rust CLI that checks Dockerfiles, Docker Compose files, and running Docker container configuration. Each finding includes a rule ID, severity, explanation, and remediation suggestion.

> Read the [limitations](#limitations) to understand the scope of the configuration findings.

## Two ways to scan

| Mode | Input | Requirements |
| --- | --- | --- |
| Static | Dockerfile and Compose files | DuckGuard executable |
| Runtime | Configuration of running containers | DuckGuard, Docker CLI (or `DUCKGUARD_DOCKER_BIN`), and access to the current Docker daemon |

Static analysis runs locally. Runtime analysis uses `docker ps` and `docker container inspect`; it does not start containers or execute commands inside them.

## Quick start

Download a package from [Releases](https://github.com/dRafaleD/DuckGuard/releases), then extract it. Rust and Cargo are **not required** to use a compiled package.

### Windows

Open PowerShell in the extracted directory:

```powershell
.\DuckGuard.exe scan "C:\path\to\project"
.\DuckGuard.exe runtime scan
```

For an optional user-level installation, run the included script:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

The script copies the executable to `%LOCALAPPDATA%\Programs\DuckGuard` and adds that directory to your user PATH. Open a new terminal and use `DuckGuard scan .`. Administrator access is not required.

### Linux

Extract the Linux archive and run:

```sh
./DuckGuard scan /path/to/project
./DuckGuard runtime scan
```

Optional installation: `sh install.sh` copies the executable to `~/.local/bin/DuckGuard`. If that directory is missing from PATH, follow the instruction printed by the installer.

Windows EXE files and Linux binaries are separate packages. Linux uses the capitalized command `DuckGuard` after installation.

## Usage

```sh
DuckGuard scan .
DuckGuard scan Dockerfile
DuckGuard scan compose.yml --format json
DuckGuard scan . --format sarif > duckguard.sarif
DuckGuard scan . --format markdown >> "$GITHUB_STEP_SUMMARY"
DuckGuard scan . --severity high --ignore-rule DG-D007 --fail-on-findings
DuckGuard scan . --write-baseline duckguard-baseline.json
DuckGuard scan . --baseline duckguard-baseline.json --fail-on-findings
DuckGuard init .
DuckGuard runtime scan
DuckGuard runtime scan --container web --timeout-secs 20
DuckGuard runtime scan --format json
DuckGuard runtime scan --severity critical --fail-on-findings
DuckGuard rules
DuckGuard rules --format json
DuckGuard --help
```

Available severity thresholds: `low`, `medium`, `high`, `critical`. The threshold filters both the displayed results and the failure condition.

Supported output formats: `text` (with automatic TTY coloring, disable via `--no-color` or `NO_COLOR`), `json`, `sarif` (SARIF v2.1.0), and `markdown`.

### Suppressing findings

- CLI flag: `--ignore-rule DG-D003,DG-C008` (repeatable)
- `.duckguardignore` in the scan target directory: list rule IDs (`DG-D003`) or path/glob patterns (`fixtures/`, `*.dev.yml`)
- Inline comments in Dockerfile or Compose files: `# duckguard:ignore DG-D003` (next instruction/service) or `# duckguard:ignore-file DG-C008`
- Baseline filtering: `--write-baseline duckguard-baseline.json` to record existing findings, then `--baseline duckguard-baseline.json` to report only new findings (works for both `scan` and `runtime scan`)

Example finding from an intentionally privileged Compose service:

```text
[Critical] DG-C001  Privileged service
  compose.yml · service web
  Privileged mode grants broad host privileges.
  Fix: Remove privileged mode and grant only necessary permissions.
```

JSON output contains `findings` and `errors`, plus `scanned_files` for static scans or `scanned_containers` for runtime scans. Review the errors array as well as the findings: a partial scan is not a clean result.

| Exit code | Meaning |
| --- | --- |
| 0 | Scan completed; failure threshold was not triggered |
| 1 | Findings meet the threshold and `--fail-on-findings` is set |
| 2 | Invalid CLI arguments or scan errors, including no supported input files |

## Checks

### Static checks

| Rule | Check |
| --- | --- |
| DG-D001 | Final Dockerfile stage has no explicit user |
| DG-D002 | Final Dockerfile stage explicitly selects root |
| DG-D003 | Base image uses latest or has no tag |
| DG-D004 | Potential hardcoded secret in ENV or ARG |
| DG-D005 | ADD instruction used instead of COPY |
| DG-D006 | Remote script piped directly to shell in RUN |
| DG-D007 | Final stage has no HEALTHCHECK |
| DG-D008 | Sensitive remote administration port exposed (`EXPOSE 22/23/3389/5900`) |
| DG-D009 | `sudo` used inside `RUN` instruction |
| DG-D010 | World-writable or setuid/setgid `chmod` in `RUN` |
| DG-C001 | Privileged Compose service |
| DG-C002 | Host network, PID, IPC, or user namespace |
| DG-C003 | Docker socket or sensitive host path mount |
| DG-C004 | Selected powerful capabilities |
| DG-C005 | Port published on all interfaces |
| DG-C006 | Compose service explicitly selects root |
| DG-C007 | Insecure security_opt configuration |
| DG-C008 | Writable service root filesystem |
| DG-C009 | Missing memory or CPU resource limits |
| DG-C010 | Service image uses latest or no tag |
| DG-C011 | Potential hardcoded secret in Compose environment |
| DG-C012 | Capabilities not dropped with `cap_drop: [ALL]` |
| DG-C013 | Potential hardcoded secret in Compose `build.args` |
| DG-C014 | Host device mapped into Compose service (`devices`) |

A missing Dockerfile USER instruction is an uncertainty: the base image may already provide a non-root user. A version tag also remains mutable; DG-D003 and DG-C010 are basic tag checks, not proof of immutable image provenance.

### Runtime checks

| Rule | Check |
| --- | --- |
| DG-R001 | Privileged container |
| DG-R002 | Host network, PID, IPC, or user namespace |
| DG-R003 | Selected sensitive host bind mounts, including Docker sockets |
| DG-R004 | Selected powerful added capabilities |
| DG-R005 | Ports published on all interfaces |
| DG-R006 | Root or unspecified Docker startup user |
| DG-R007 | Writable root filesystem |
| DG-R008 | No explicit container memory limit |
| DG-R009 | No explicit container CPU quota |
| DG-R010 | Insecure SecurityOpt configuration |
| DG-R011 | No explicit container PIDs limit |
| DG-R012 | Potential credential in container environment |
| DG-R013 | Container does not drop `ALL` capabilities |
| DG-R014 | OOM killer disabled for container |
| DG-R015 | Host device mapped into container (`HostConfig.Devices`) |

These checks describe Docker configuration. For example, an entrypoint can switch from the configured startup user to a different process user.

## Limitations

- Dockerfile parsing supports line continuations, heredocs, and stage inheritance for `USER` / `HEALTHCHECK`, but does not evaluate shell control flow, build-time `ARG` substitutions, or external build targets.
- Compose interpolation, merged files, `extends`, and `include` directives are not resolved.
- Discovery recognizes `Dockerfile`, `Dockerfile.*`, `*.dockerfile`, `compose.yml`, `compose.yaml`, `compose.*.yml`, `compose.*.yaml`, `docker-compose.yml`, `docker-compose.yaml`, `docker-compose.*.yml`, and `docker-compose.*.yaml`. It skips symlinks and common generated directories (such as `.git`, `node_modules`, `target`, `.venv`, `dist`, `build`).
- Compose findings identify services rather than source line numbers.
- Runtime analysis does not inspect process identities, effective Linux capabilities, traffic, or container files, and does not compare runtime settings with Compose.
- Host firewalls, Docker Desktop networking, user namespace remapping, and parent cgroup limits affect the interpretation of findings.
- Bind-mount, capability, and credential-name checks cover selected patterns, not every dangerous configuration.
- Docker failures, command timeouts, and containers disappearing during inspection are reported as errors.
- Local validation has covered Windows with Docker Desktop Linux containers. Native Linux build checks are provided through CI; Windows containers are not validated.

## Build from source

For contributors, install a stable Rust toolchain with Cargo:

```sh
git clone https://github.com/dRafaleD/DuckGuard.git
cd DuckGuard
cargo build --release --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

The resulting binary is `target/release/duckguard.exe` on Windows or `target/release/duckguard` on Linux.

Run `powershell -File scripts/package.ps1` on Windows to create a portable ZIP in `dist/`. The [build workflow](.github/workflows/build.yml) checks and packages Windows and Linux binaries.

## Project structure

```text
src/
  main.rs       CLI, filtering, and report output
  baseline.rs   Baseline snapshot serialization and filtering
  discovery.rs  Supported file discovery and .duckguardignore
  model.rs      Findings, severities, rule metadata, and static reports
  rules.rs      Rule catalog and shared security classifiers
  sarif.rs      SARIF v2.1.0 report serialization
  markdown.rs   Markdown report rendering and severity counts
  scan.rs       Static scanner facade and inline ignore helpers
  dockerfile.rs Dockerfile parser and checks
  compose.rs    Docker Compose parser and checks
  runtime.rs    Docker configuration collection and checks
tests/          CLI and fake-container runtime integration tests
examples/       Hardened/insecure sample files and GitHub Actions workflow
scripts/        Optional installers and Windows packaging
```

## Contributing

Small, reproducible reports are welcome. Include the DuckGuard version, operating system, command, expected behavior, and a minimal input with secrets removed. For new rules, provide both a configuration that should trigger the rule and one that should not.

## License

[MIT](LICENSE) © 2026 Eren Erdoğan and DuckGuard contributors.

