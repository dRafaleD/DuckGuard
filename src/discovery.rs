use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};
use walkdir::WalkDir;

const SKIPPED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
    ".terraform",
    "vendor",
];

#[derive(Debug, Default, Clone)]
pub struct IgnoreConfig {
    pub ignored_rules: HashSet<String>,
    pub ignored_paths: Vec<String>,
}

impl IgnoreConfig {
    /// Loads `.duckguardignore` from the scan target directory (or file's parent directory).
    pub fn load_for_target(target: &Path) -> (Self, Vec<String>) {
        let ignore_file = if target.is_dir() {
            Some(target.join(".duckguardignore"))
        } else {
            target.parent().map(|p| {
                if p.as_os_str().is_empty() {
                    PathBuf::from(".duckguardignore")
                } else {
                    p.join(".duckguardignore")
                }
            })
        };

        let Some(path) = ignore_file else {
            return (Self::default(), vec![]);
        };
        if !path.is_file() {
            return (Self::default(), vec![]);
        }

        match fs::read_to_string(&path) {
            Ok(content) => (Self::parse(&content), vec![]),
            Err(e) => (
                Self::default(),
                vec![format!(
                    "{}: failed to read ignore file: {e}",
                    path.display()
                )],
            ),
        }
    }

    pub fn parse(content: &str) -> Self {
        let mut config = Self::default();
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("DG-")
                && !line.contains('/')
                && !line.contains('\\')
                && !line.contains('*')
            {
                config.ignored_rules.insert(upper);
            } else {
                let norm = line.replace('\\', "/");
                let norm = norm.strip_prefix("./").unwrap_or(&norm).to_string();
                if !norm.is_empty() {
                    config.ignored_paths.push(norm);
                }
            }
        }
        config
    }

    pub fn is_path_ignored(&self, root: &Path, candidate: &Path) -> bool {
        if self.ignored_paths.is_empty() {
            return false;
        }
        let rel = candidate
            .strip_prefix(root)
            .unwrap_or(candidate)
            .to_string_lossy()
            .replace('\\', "/");
        let rel = rel.strip_prefix("./").unwrap_or(&rel);
        let file_name = candidate
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();

        self.ignored_paths.iter().any(|pattern| {
            let pat = pattern.as_str();
            if let Some(dir) = pat.strip_suffix('/') {
                if dir.contains('/') {
                    rel.starts_with(&format!("{dir}/")) || rel == dir
                } else {
                    rel.starts_with(&format!("{dir}/")) || rel.contains(&format!("/{dir}/"))
                }
            } else if pat.contains('*') || pat.contains('?') {
                wildcard_match(pat, rel) || (!pat.contains('/') && wildcard_match(pat, &file_name))
            } else if pat.contains('/') {
                rel == pat || rel.starts_with(&format!("{pat}/"))
            } else {
                rel == pat || file_name == pat || rel.split('/').any(|seg| seg == pat)
            }
        })
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Classifies a file as Dockerfile (`Some(true)`), Compose (`Some(false)`), or unsupported (`None`).
pub fn kind(path: &Path) -> Option<bool> {
    let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    if name.ends_with(".dockerignore") {
        return None;
    }
    if name == "dockerfile"
        || name.starts_with("dockerfile.")
        || (name.ends_with(".dockerfile") && name.len() > ".dockerfile".len())
    {
        Some(true)
    } else if matches!(
        name.as_str(),
        "compose.yaml" | "compose.yml" | "docker-compose.yml" | "docker-compose.yaml"
    ) || ((name.starts_with("compose.") || name.starts_with("docker-compose."))
        && (name.ends_with(".yml") || name.ends_with(".yaml")))
    {
        Some(false)
    } else {
        None
    }
}

pub fn discover_with_ignore(path: &Path, ignore: &IgnoreConfig) -> (Vec<PathBuf>, Vec<String>) {
    if !path.exists() {
        return (
            vec![],
            vec![format!("{}: path does not exist", path.display())],
        );
    }
    if path.is_file() {
        return if kind(path).is_some() {
            (vec![path.to_owned()], vec![])
        } else {
            (
                vec![],
                vec![format!("{}: unsupported file name", path.display())],
            )
        };
    }
    let mut files = Vec::new();
    let mut errors = Vec::new();
    for entry in WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let skipped = e
                .file_name()
                .to_str()
                .is_some_and(|name| SKIPPED_DIRS.contains(&name));
            !skipped && !ignore.is_path_ignored(path, e.path())
        })
    {
        match entry {
            Ok(e)
                if e.file_type().is_file()
                    && kind(e.path()).is_some()
                    && !ignore.is_path_ignored(path, e.path()) =>
            {
                files.push(e.into_path())
            }
            Ok(_) => {}
            Err(e) => errors.push(e.to_string()),
        }
    }
    files.sort();
    (files, errors)
}

#[cfg(test)]
pub fn discover(path: &Path) -> (Vec<PathBuf>, Vec<String>) {
    discover_with_ignore(path, &IgnoreConfig::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(prefix: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "duckguard_disc_{prefix}_{}_{}",
                std::process::id(),
                n
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn classifies_supported_filenames() {
        assert_eq!(kind(Path::new("Dockerfile")), Some(true));
        assert_eq!(kind(Path::new("Dockerfile.prod")), Some(true));
        assert_eq!(kind(Path::new("api.dockerfile")), Some(true));
        assert_eq!(kind(Path::new("compose.yml")), Some(false));
        assert_eq!(kind(Path::new("compose.prod.yaml")), Some(false));
        assert_eq!(kind(Path::new("docker-compose.yml")), Some(false));
        assert_eq!(kind(Path::new("docker-compose.override.yaml")), Some(false));

        assert_eq!(kind(Path::new(".dockerignore")), None);
        assert_eq!(kind(Path::new("Dockerfile.dockerignore")), None);
        assert_eq!(kind(Path::new(".dockerfile")), None);
        assert_eq!(kind(Path::new("docker-compose.yml.bak")), None);
        assert_eq!(kind(Path::new("README.md")), None);
    }

    #[test]
    fn discovery_skips_ignored_dirs_and_honors_duckguardignore() {
        let dir = TempDir::new("ignore");
        let root = &dir.0;

        fs::write(root.join("Dockerfile"), "FROM alpine:3.20\n").unwrap();
        fs::write(root.join("app.dockerfile"), "FROM alpine:3.20\n").unwrap();
        fs::create_dir_all(root.join("fixtures")).unwrap();
        fs::write(root.join("fixtures/Dockerfile"), "FROM ubuntu:latest\n").unwrap();
        fs::create_dir_all(root.join(".venv")).unwrap();
        fs::write(root.join(".venv/Dockerfile"), "FROM ubuntu:latest\n").unwrap();
        fs::write(root.join("compose.dev.yml"), "services: {}\n").unwrap();
        fs::write(
            root.join(".duckguardignore"),
            "# ignore rules and test fixtures\nDG-D003\nfixtures/\n*.dev.yml\n",
        )
        .unwrap();

        let (cfg, errs) = IgnoreConfig::load_for_target(root);
        assert!(errs.is_empty());
        assert!(cfg.ignored_rules.contains("DG-D003"));

        let (files, disc_errs) = discover_with_ignore(root, &cfg);
        assert!(disc_errs.is_empty());
        let names: Vec<String> = files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["Dockerfile", "app.dockerfile"]);

        let (all_files, _) = discover(root);
        assert_eq!(all_files.len(), 4);
    }
}
