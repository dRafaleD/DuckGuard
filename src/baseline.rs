use crate::model::Finding;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fs, path::Path};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub struct BaselineEntry {
    pub rule_id: String,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub location: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BaselineFile {
    pub version: u32,
    pub entries: Vec<BaselineEntry>,
}

fn normalize_file(file: &str) -> String {
    let norm = file.replace('\\', "/");
    norm.strip_prefix("./").unwrap_or(&norm).to_string()
}

fn entry_from_finding(f: &Finding) -> BaselineEntry {
    BaselineEntry {
        rule_id: f.rule_id.to_ascii_uppercase(),
        file: normalize_file(&f.file),
        location: f.location.clone(),
    }
}

pub fn write_baseline(path: &Path, findings: &[Finding]) -> Result<usize, String> {
    let mut entries: Vec<BaselineEntry> = findings.iter().map(entry_from_finding).collect();
    entries.sort();
    entries.dedup();
    let count = entries.len();

    let payload = BaselineFile {
        version: 1,
        entries,
    };
    let json = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("Failed to serialize baseline: {e}"))?;
    fs::write(path, format!("{json}\n"))
        .map_err(|e| format!("Failed to write baseline {}: {e}", path.display()))?;
    Ok(count)
}

pub fn filter_against_baseline(path: &Path, findings: &mut Vec<Finding>) -> Result<usize, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read baseline {}: {e}", path.display()))?;
    let parsed: BaselineFile = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid baseline JSON {}: {e}", path.display()))?;
    if parsed.version != 1 {
        return Err(format!(
            "Unsupported baseline version {} in {}",
            parsed.version,
            path.display()
        ));
    }

    let known: HashSet<BaselineEntry> = parsed
        .entries
        .into_iter()
        .map(|e| BaselineEntry {
            rule_id: e.rule_id.to_ascii_uppercase(),
            file: normalize_file(&e.file),
            location: e.location,
        })
        .collect();

    let before = findings.len();
    findings.retain(|f| !known.contains(&entry_from_finding(f)));
    Ok(before - findings.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn sample_finding(rule_id: &'static str, file: &str, location: Option<&str>) -> Finding {
        Finding {
            rule_id,
            severity: Severity::High,
            title: "Sample",
            file: file.to_string(),
            location: location.map(str::to_string),
            line: None,
            detail: "detail".to_string(),
            recommendation: "fix",
        }
    }

    #[test]
    fn write_and_filter_baseline_normalizes_paths() {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "duckguard_baseline_{}_{}.json",
            std::process::id(),
            n
        ));

        let initial = vec![
            sample_finding("DG-D002", r".\api\Dockerfile", Some("line 5")),
            sample_finding("DG-D002", r"api\Dockerfile", Some("line 5")),
        ];
        let written = write_baseline(&path, &initial).unwrap();
        assert_eq!(written, 1);

        let mut current = vec![
            sample_finding("DG-D002", "api/Dockerfile", Some("line 5")),
            sample_finding("DG-D003", "api/Dockerfile", Some("line 1")),
        ];
        let suppressed = filter_against_baseline(&path, &mut current).unwrap();
        assert_eq!(suppressed, 1);
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].rule_id, "DG-D003");

        let _ = fs::remove_file(&path);
    }
}
