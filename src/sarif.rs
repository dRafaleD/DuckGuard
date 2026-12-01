use crate::{
    model::{Finding, Severity},
    rules,
};
use serde_json::{json, Value};

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

fn security_severity_score(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.0",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "2.5",
    }
}

/// Converts DuckGuard findings into a SARIF v2.1.0 JSON document.
pub fn to_sarif(findings: &[Finding]) -> Value {
    let driver_rules: Vec<Value> = rules::RULES
        .iter()
        .map(|rule| {
            json!({
                "id": rule.id,
                "name": rule.name,
                "shortDescription": { "text": rule.name },
                "fullDescription": { "text": rule.description },
                "defaultConfiguration": {
                    "level": sarif_level(rule.severity)
                },
                "properties": {
                    "category": rule.category.to_string(),
                    "severity": rule.severity.to_string().to_ascii_lowercase(),
                    "security-severity": security_severity_score(rule.severity),
                }
            })
        })
        .collect();

    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let uri = f
                .file
                .strip_prefix("container: ")
                .map(|c| format!("container/{c}"))
                .unwrap_or_else(|| f.file.replace('\\', "/"));

            let mut physical_location = json!({
                "artifactLocation": { "uri": uri }
            });
            if let Some(line) = f.line {
                physical_location["region"] = json!({ "startLine": line });
            }

            let mut location_obj = json!({
                "physicalLocation": physical_location
            });
            if let Some(loc) = &f.location {
                location_obj["logicalLocations"] = json!([{
                    "name": loc,
                    "kind": "member"
                }]);
            }

            json!({
                "ruleId": f.rule_id,
                "level": sarif_level(f.severity),
                "message": {
                    "text": format!("{} ({}) Fix: {}", f.title, f.detail, f.recommendation)
                },
                "locations": [location_obj],
                "properties": {
                    "severity": f.severity.to_string().to_ascii_lowercase()
                }
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "DuckGuard",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": env!("CARGO_PKG_REPOSITORY"),
                    "rules": driver_rules
                }
            },
            "results": results
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Finding;

    #[test]
    fn generates_valid_sarif_v2_1_0() {
        let findings = vec![
            Finding {
                rule_id: "DG-D002",
                severity: Severity::High,
                title: "Final stage explicitly uses root",
                file: r"sub\Dockerfile".to_string(),
                location: Some("line 4".to_string()),
                line: Some(4),
                detail: "The final USER instruction selects root.".to_string(),
                recommendation: "Use a dedicated non-root user when possible.",
            },
            Finding {
                rule_id: "DG-R007",
                severity: Severity::Low,
                title: "Writable root filesystem",
                file: "container: web".to_string(),
                location: None,
                line: None,
                detail: "The container root filesystem is writable.".to_string(),
                recommendation: "Use a read-only root filesystem where compatible.",
            },
        ];

        let doc = to_sarif(&findings);
        assert_eq!(doc["version"], "2.1.0");
        let results = doc["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "sub/Dockerfile"
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            4
        );
        assert_eq!(results[1]["level"], "note");
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "container/web"
        );
        assert!(!doc["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .is_empty());
    }
}
