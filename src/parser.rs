use std::collections::BTreeSet;
use serde::Deserialize;

use crate::model::{FfufEndpoint, NucleiFinding};

#[derive(Debug, Deserialize)]
struct TorCheckResponse {
    #[serde(rename = "IsTor")]
    is_tor: bool,
    #[serde(rename = "IP")]
    ip: String,
}

pub fn parse_tor_check(raw: &str) -> Option<(bool, String)> {
    let trimmed = raw.trim();
    let parsed: TorCheckResponse = serde_json::from_str(trimmed).ok()?;
    Some((parsed.is_tor, parsed.ip))
}

#[derive(Debug, Deserialize)]
struct FfufFile {
    #[serde(default)]
    results: Vec<FfufRawResult>,
}

#[derive(Debug, Deserialize)]
struct FfufRawResult {
    status: u16,
    length: u64,
    #[serde(default)]
    url: String,
    #[serde(default)]
    input: FfufInput,
}

#[derive(Debug, Default, Deserialize)]
struct FfufInput {
    #[serde(rename = "FUZZ", default)]
    fuzz: String,
}

pub fn parse_ffuf_json(raw: &str) -> Result<Vec<FfufEndpoint>, String> {
    let parsed: FfufFile =
        serde_json::from_str(raw).map_err(|e| format!("Failed to parse ffuf.json: {e}"))?;
    let mut out: Vec<FfufEndpoint> = parsed
        .results
        .into_iter()
        .map(|r| FfufEndpoint {
            status: r.status,
            length: r.length,
            path: r.input.fuzz,
            url: r.url,
        })
        .collect();
    out.sort_by(|a, b| a.status.cmp(&b.status).then(a.path.cmp(&b.path)));
    out.dedup();
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct NucleiRawLine {
    #[serde(rename = "template-id", default)]
    template_id: String,
    #[serde(default)]
    info: NucleiInfo,
    #[serde(rename = "matched-at", default)]
    matched_at: String,
}

#[derive(Debug, Default, Deserialize)]
struct NucleiInfo {
    #[serde(default)]
    name: String,
    #[serde(default)]
    severity: String,
}

pub fn parse_nuclei_jsonl(raw: &str) -> Vec<NucleiFinding> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<NucleiRawLine>(trimmed) {
            out.push(NucleiFinding {
                template_id: parsed.template_id,
                name: parsed.info.name,
                severity: parsed.info.severity,
                matched_at: parsed.matched_at,
            });
        }
    }
    out
}

pub fn extract_api_routes(js_content: &str) -> Vec<String> {
    let mut routes = BTreeSet::new();
    for prefix in ["/api/", "/rest/"] {
        let mut search_from = 0;
        while let Some(pos) = js_content[search_from..].find(prefix) {
            let start = search_from + pos;
            let rest = &js_content[start..];
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-')))
                .unwrap_or(rest.len());
            let candidate = &rest[..end];
            if candidate.len() > prefix.len() {
                routes.insert(candidate.to_string());
            }
            search_from = start + prefix.len();
        }
    }
    routes.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tor_check_json() {
        let raw = r#"{"IsTor":true,"IP":"23.129.64.160"}"#;
        let parsed = parse_tor_check(raw).expect("valid json");
        assert_eq!(parsed, (true, "23.129.64.160".to_string()));
    }

    #[test]
    fn parses_ffuf_json_output() {
        let raw = r#"{
            "results": [
                {"status": 200, "length": 1520, "url": "http://t/metrics", "input": {"FUZZ": "metrics"}},
                {"status": 403, "length": 118, "url": "http://t/admin", "input": {"FUZZ": "admin"}}
            ]
        }"#;
        let res = parse_ffuf_json(raw).expect("valid ffuf");
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].path, "metrics");
        assert_eq!(res[1].status, 403);
    }

    #[test]
    fn parses_nuclei_jsonl_output() {
        let raw = r#"{"template-id":"prometheus-metrics","info":{"name":"Prometheus Metrics","severity":"medium"},"matched-at":"http://t/metrics"}
not json line
{"template-id":"http-missing-security-headers","info":{"name":"Missing Headers","severity":"info"},"matched-at":"http://t/"}"#;
        let findings = parse_nuclei_jsonl(raw);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].template_id, "prometheus-metrics");
        assert_eq!(findings[0].severity, "medium");
        assert_eq!(findings[1].severity, "info");
    }

    #[test]
    fn extracts_routes_from_main_js() {
        let js = r#"fetch("/rest/admin/application-version");const x='/api/Challenges/';"#;
        let routes = extract_api_routes(js);
        assert_eq!(
            routes,
            vec!["/api/Challenges/", "/rest/admin/application-version"]
        );
    }
}
