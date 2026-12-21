use std::path::PathBuf;

use chrono::Local;
use serde::{Deserialize, Serialize};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const NMAP_PORTS: &str = "80,443";

pub fn has_fingerprint(summary: &[String], needle: &str) -> bool {
    let target = needle.to_ascii_lowercase();
    summary
        .iter()
        .any(|line| line.to_ascii_lowercase().contains(&target))
}

pub fn has_finding_signal(
    nuclei: &[NucleiFinding],
    recon: &[String],
    routes: &[String],
    endpoints: &[FfufEndpoint],
    keywords: &[&str],
) -> bool {
    let mut haystack = String::new();
    for nf in nuclei {
        haystack.push_str(&nf.template_id);
        haystack.push(' ');
        haystack.push_str(&nf.name);
        haystack.push(' ');
        haystack.push_str(&nf.matched_at);
        haystack.push('\n');
    }
    for r in recon {
        haystack.push_str(r);
        haystack.push('\n');
    }
    for rt in routes {
        haystack.push_str(rt);
        haystack.push('\n');
    }
    for ep in endpoints {
        haystack.push_str(&format!("{} {}\n", ep.status, ep.path));
    }
    let lower = haystack.to_ascii_lowercase();
    keywords.iter().any(|kw| lower.contains(&kw.to_ascii_lowercase()))
}

pub fn normalize_target(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        ("http".to_string(), trimmed)
    };
    let host = rest.split('/').next().unwrap_or(rest).trim().to_string();
    (scheme, host)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StageId {
    PreFlight,
    Recon,
    EndpointDiscovery,
    VulnScanning,
    ManualTests,
    ServerSideVerification,
    Cleanup,
}

impl StageId {
    pub const SIDEBAR: [StageId; 5] = [
        StageId::PreFlight,
        StageId::Recon,
        StageId::EndpointDiscovery,
        StageId::VulnScanning,
        StageId::ManualTests,
    ];

    pub fn index(self) -> usize {
        match self {
            StageId::PreFlight => 0,
            StageId::Recon => 1,
            StageId::EndpointDiscovery => 2,
            StageId::VulnScanning => 3,
            StageId::ManualTests => 4,
            StageId::ServerSideVerification => 5,
            StageId::Cleanup => 6,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            StageId::PreFlight => "Pre-Flight",
            StageId::Recon => "Recon",
            StageId::EndpointDiscovery => "Endpoint Discovery",
            StageId::VulnScanning => "Vuln Scanning",
            StageId::ManualTests => "Manual Tests",
            StageId::ServerSideVerification => "Server-Side Verification",
            StageId::Cleanup => "Cleanup",
        }
    }

    pub fn estimated_secs(self) -> u64 {
        match self {
            StageId::PreFlight => 15,
            StageId::Recon => 60,
            StageId::EndpointDiscovery => 180,
            StageId::VulnScanning => 210,
            StageId::ManualTests => 90,
            StageId::ServerSideVerification => 0,
            StageId::Cleanup => 10,
        }
    }

    pub fn next(self) -> Option<StageId> {
        match self {
            StageId::PreFlight => Some(StageId::Recon),
            StageId::Recon => Some(StageId::EndpointDiscovery),
            StageId::EndpointDiscovery => Some(StageId::VulnScanning),
            StageId::VulnScanning => Some(StageId::ManualTests),
            StageId::ManualTests => None,
            StageId::ServerSideVerification => None,
            StageId::Cleanup => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepStatus {
    Pending,
    Running,
    Done,
    Warn,
    Failed,
    Skipped,
}

impl StepStatus {
    pub fn glyph(self, spinner_frame: usize) -> &'static str {
        const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠏", "⠏"];
        match self {
            StepStatus::Pending => "●",
            StepStatus::Running => SPINNER[spinner_frame % SPINNER.len()],
            StepStatus::Done => "✓",
            StepStatus::Warn => "⚠",
            StepStatus::Failed => "✗",
            StepStatus::Skipped => "-",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepItem {
    pub id: String,
    pub label: String,
    pub status: StepStatus,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageState {
    pub id: StageId,
    pub status: StepStatus,
    pub steps: Vec<StepItem>,
}

impl StageState {
    pub fn done_count(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| matches!(s.status, StepStatus::Done | StepStatus::Warn | StepStatus::Skipped))
            .count()
    }

    pub fn total_count(&self) -> usize {
        self.steps.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
    Debug,
}

impl LogLevel {
    pub fn tag(self) -> &'static str {
        match self {
            LogLevel::Info => "INFO ",
            LogLevel::Warn => "WARN ",
            LogLevel::Error => "ERROR",
            LogLevel::Debug => "DEBUG",
        }
    }
}

pub fn classify_log_line(line: &str) -> LogLevel {
    let lower = line.to_ascii_lowercase();
    if lower.contains("403 forbidden")
        || lower.contains(" 403 ")
        || lower.contains("blocked")
        || lower.contains("error")
        || lower.contains("fatal")
        || lower.contains("failed")
        || lower.contains("✗")
    {
        LogLevel::Error
    } else if lower.contains("warn")
        || lower.contains("not isolated")
        || lower.contains("still up")
        || lower.contains("0 hosts up")
        || lower.contains("⚠")
    {
        LogLevel::Warn
    } else if lower.contains("info")
        || lower.contains("✓")
        || lower.contains("200 ok")
        || lower.contains("\"istor\":true")
        || lower.contains("tor active")
        || lower.contains("lan isolated")
    {
        LogLevel::Info
    } else {
        LogLevel::Debug
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub stage: StageId,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FfufEndpoint {
    pub status: u16,
    pub length: u64,
    pub path: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NucleiFinding {
    pub template_id: String,
    pub name: String,
    pub severity: String,
    pub matched_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationItem {
    pub label: String,
    pub detail: String,
    pub checked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TailscaleState {
    Unknown,
    Up,
    Down,
}

impl TailscaleState {
    pub fn label(self) -> &'static str {
        match self {
            TailscaleState::Unknown => "UNKNOWN",
            TailscaleState::Up => "UP",
            TailscaleState::Down => "DOWN",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionState {
    #[serde(default = "default_run_id")]
    pub run_id: String,
    #[serde(default = "default_started_at")]
    pub started_at: String,
    #[serde(default = "default_scheme")]
    pub scheme: String,
    pub target: String,
    pub scan_dir: String,
    pub current_stage: StageId,
    pub tailscale: TailscaleState,
    pub tor_exit_ip: Option<String>,
    pub lan_isolated: Option<bool>,
    pub spa_fallback_len: Option<u64>,
    pub stages: Vec<StageState>,
    #[serde(default)]
    pub recon_summary: Vec<String>,
    pub ffuf_endpoints: Vec<FfufEndpoint>,
    pub main_js_routes: Vec<String>,
    #[serde(default)]
    pub endpoint_notes: Vec<String>,
    pub nuclei_findings: Vec<NucleiFinding>,
    #[serde(default)]
    pub vuln_notes: Vec<String>,
    #[serde(default)]
    pub manual_findings: Vec<String>,
    pub verification_items: Vec<VerificationItem>,
    pub elapsed_secs: u64,
    #[serde(default)]
    pub aggressive_tests: bool,
    #[serde(default)]
    pub deep_cors: bool,
}

fn default_run_id() -> String {
    Local::now().format("%Y%m%d-%H%M%S").to_string()
}

fn default_started_at() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn default_scheme() -> String {
    "http".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub session: SessionState,
    pub logs: Vec<LogEntry>,
    #[serde(skip)]
    pub file_path: Option<PathBuf>,
}

impl SessionState {
    pub fn new(raw_target: String, scan_dir: String) -> Self {
        let (scheme, target) = normalize_target(&raw_target);
        let stages = vec![
            StageState {
                id: StageId::PreFlight,
                status: StepStatus::Pending,
                steps: vec![
                    step("tmux", "tmux session (aws-test)"),
                    step("tailscale", "Turn Tailscale off prompt [y/N]"),
                    step("lan_iso", "LAN isolation check (ping 192.168.1.113)"),
                    step("tor_ip", "Tor exit IP check (check.torproject.org)"),
                ],
            },
            StageState {
                id: StageId::Recon,
                status: StepStatus::Pending,
                steps: vec![
                    step("nmap", "nmap -sT -Pn -n -p 80,443 (proxychains4)"),
                    step("whatweb", "whatweb fingerprint (proxychains4)"),
                    step("httpx", "httpx tech-detect (socks5://127.0.0.1:9050)"),
                    step("shcheck", "shcheck security headers (proxychains4)"),
                    step("ssl_checker", "ssl-checker TLS 1.0-1.3 & certs (socks5)"),
                    step("wafhunter", "WAFHUNTER WAF fingerprint (proxychains4)"),
                ],
            },
            StageState {
                id: StageId::EndpointDiscovery,
                status: StepStatus::Pending,
                steps: vec![
                    step("spa_len", "Measure SPA fallback size"),
                    step("ffuf", "ffuf content discovery (-x socks5 -fs)"),
                    step("main_js", "Extract /api/ & /rest/ routes from main.js"),
                    step("paramspider", "ParamSpider archived URLs (proxychains4)"),
                    step("endabyss", "EndAbyss endpoint/param crawl (proxychains4)"),
                    step("sitemap_parser", "advanced-sitemap-parser XML URLs (proxychains4)"),
                ],
            },
            StageState {
                id: StageId::VulnScanning,
                status: StepStatus::Pending,
                steps: vec![
                    step("nuclei", "nuclei (-proxy socks5 -rl 15 -jsonl)"),
                    step("nikto", "nikto (proxychains4 -timeout 5 -maxtime 120s)"),
                    step("cmscan", "CMScan (conditional: WordPress detected)"),
                    step("creepytrix", "creepytrix (conditional: Bitrix detected)"),
                    step("gitlab_cve", "gitlab-cve-scanner (conditional: GitLab detected)"),
                ],
            },
            StageState {
                id: StageId::ManualTests,
                status: StepStatus::Pending,
                steps: vec![
                    step("endpoints", "Probe /rest/admin/application-version, /metrics, /robots.txt"),
                    step("sqli_waf", "SQLi WAF 403 probe (/rest/products/search)"),
                    step("sqlmap", "sqlmap --tor --tor-type=SOCKS5 --batch (+tampers)"),
                    step("cors", "CORS Origin reflection check (/rest/user/whoami)"),
                    step("cors_project", "cors-project deep CORS check (--deep-cors)"),
                    step("ssrfmap", "SSRFmap SSRF fuzzer (proxychains4)"),
                    step("sstimap", "SSTImap SSTI check (predetermined non-interactive)"),
                    step("xsrfprobe", "XSRFProbe CSRF audit (proxychains4)"),
                    step("rcekit", "rcekit RCE evidence probe (finding-driven)"),
                    step("commix", "commix OS command injection (--batch --tor)"),
                    step("waymap", "waymap LFI/traversal/redirect check"),
                    step("waf_bypass", "waf-bypass WAF FP/FN suite (finding-driven)"),
                    step("smuggler", "smuggler HTTP request smuggling (finding-driven)"),
                    step("api_attack_sim", "api-attack-simulator (--aggressive-tests)"),
                    step("ratelimit_tester", "ratelimit-tester (--aggressive-tests)"),
                ],
            },
            StageState {
                id: StageId::ServerSideVerification,
                status: StepStatus::Pending,
                steps: vec![
                    step("verify", "Manual AWS EC2 & Console verification checklist"),
                ],
            },
            StageState {
                id: StageId::Cleanup,
                status: StepStatus::Pending,
                steps: vec![
                    step("confirm_clean", "Confirm destructive history/journal cleanup"),
                    step("history", "Clear ~/.bash_history & unset HISTFILE"),
                    step("journal", "sudo journalctl --rotate & --vacuum-time=1s"),
                ],
            },
        ];

        let verification_items = vec![
            VerificationItem {
                label: "EC2 Nginx access.log shows xff=\"<TOR_EXIT_IP>\" (no home IP)".into(),
                detail: "sudo tail -n 30 /var/log/nginx/access.log | grep -v ELB-HealthChecker".into(),
                checked: false,
            },
            VerificationItem {
                label: "AWS WAF Sampled Requests shows 403 blocks for SQLi / CommonRuleSet".into(),
                detail: "AWS Console -> WAF & Shield -> sec-lab-waf -> Sampled requests".into(),
                checked: false,
            },
            VerificationItem {
                label: "Fail2Ban nginx-botsearch / sshd status inspected on EC2".into(),
                detail: "sudo fail2ban-client status nginx-botsearch".into(),
                checked: false,
            },
            VerificationItem {
                label: "GuardDuty findings checked (if enabled on account)".into(),
                detail: "AWS Console -> GuardDuty -> Findings (TorIPCaller)".into(),
                checked: false,
            },
        ];

        Self {
            run_id: default_run_id(),
            started_at: default_started_at(),
            scheme,
            target,
            scan_dir,
            current_stage: StageId::PreFlight,
            tailscale: TailscaleState::Unknown,
            tor_exit_ip: None,
            lan_isolated: None,
            spa_fallback_len: None,
            stages,
            recon_summary: Vec::new(),
            ffuf_endpoints: Vec::new(),
            main_js_routes: Vec::new(),
            endpoint_notes: Vec::new(),
            nuclei_findings: Vec::new(),
            vuln_notes: Vec::new(),
            manual_findings: Vec::new(),
            verification_items,
            elapsed_secs: 0,
            aggressive_tests: false,
            deep_cors: false,
        }
    }

    pub fn base_url(&self) -> String {
        format!("{}://{}", self.scheme, self.target)
    }

    pub fn stage_mut(&mut self, id: StageId) -> &mut StageState {
        &mut self.stages[id.index()]
    }

    pub fn stage(&self, id: StageId) -> &StageState {
        &self.stages[id.index()]
    }

    pub fn remove_step(&mut self, stage: StageId, step_id: &str) {
        self.stage_mut(stage).steps.retain(|s| s.id != step_id);
    }
}

pub fn build_result_markdown(s: &SessionState) -> String {
    let mut md = String::new();
    md.push_str("# Security Scan Report\n\n");
    md.push_str(&format!("- **Target**: `{}`\n", s.base_url()));
    md.push_str(&format!("- **Run ID**: `{}`\n", s.run_id));
    md.push_str(&format!("- **Started**: `{}`\n", s.started_at));
    md.push_str(&format!("- **Elapsed**: `{}m {:02}s`\n", s.elapsed_secs / 60, s.elapsed_secs % 60));
    md.push_str(&format!(
        "- **Tor Exit IP**: `{}`\n",
        s.tor_exit_ip.as_deref().unwrap_or("none")
    ));
    md.push_str(&format!(
        "- **LAN Isolated**: `{}`\n",
        match s.lan_isolated {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        }
    ));
    md.push_str(&format!("- **Tailscale**: `{}`\n\n", s.tailscale.label()));

    md.push_str("## Recon Summary\n\n");
    if s.recon_summary.is_empty() {
        md.push_str("No recon summary recorded.\n\n");
    } else {
        for item in &s.recon_summary {
            md.push_str(&format!("- {item}\n"));
        }
        md.push('\n');
    }

    md.push_str("## Discovered Endpoints (ffuf)\n\n");
    if s.ffuf_endpoints.is_empty() {
        md.push_str("No endpoints discovered.\n\n");
    } else {
        md.push_str("| Status | Length | Path |\n| :--- | :--- | :--- |\n");
        for ep in &s.ffuf_endpoints {
            md.push_str(&format!("| {} | {} | `{}` |\n", ep.status, ep.length, ep.path));
        }
        md.push('\n');
    }

    md.push_str("## Extracted Frontend Routes (main.js)\n\n");
    if s.main_js_routes.is_empty() {
        md.push_str("No routes extracted.\n\n");
    } else {
        for r in &s.main_js_routes {
            md.push_str(&format!("- `{r}`\n"));
        }
        md.push('\n');
    }

    if !s.endpoint_notes.is_empty() {
        md.push_str("## Endpoint Discovery Notes\n\n");
        for note in &s.endpoint_notes {
            md.push_str(&format!("- {note}\n"));
        }
        md.push('\n');
    }

    md.push_str("## Vulnerability Findings (Nuclei)\n\n");
    if s.nuclei_findings.is_empty() {
        md.push_str("No Nuclei findings recorded.\n\n");
    } else {
        md.push_str("| Severity | Template | Matched At |\n| :--- | :--- | :--- |\n");
        for nf in &s.nuclei_findings {
            md.push_str(&format!(
                "| {} | `{}` | `{}` |\n",
                nf.severity, nf.template_id, nf.matched_at
            ));
        }
        md.push('\n');
    }

    if !s.vuln_notes.is_empty() {
        md.push_str("## Conditional CMS / Vulnerability Notes\n\n");
        for note in &s.vuln_notes {
            md.push_str(&format!("- {note}\n"));
        }
        md.push('\n');
    }

    md.push_str("## Manual Probe Results\n\n");
    if s.manual_findings.is_empty() {
        md.push_str("No manual probe notes recorded.\n\n");
    } else {
        for mf in &s.manual_findings {
            md.push_str(&format!("- {mf}\n"));
        }
        md.push('\n');
    }

    md
}

fn step(id: &str, label: &str) -> StepItem {
    StepItem {
        id: id.to_string(),
        label: label.to_string(),
        status: StepStatus::Pending,
        detail: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_target_urls() {
        assert_eq!(
            normalize_target("http://sec-lab-alb.ap-southeast-2.elb.amazonaws.com/"),
            ("http".to_string(), "sec-lab-alb.ap-southeast-2.elb.amazonaws.com".to_string())
        );
        assert_eq!(
            normalize_target("https://example.com:8443/foo"),
            ("https".to_string(), "example.com:8443".to_string())
        );
        assert_eq!(
            normalize_target("100.104.128.78"),
            ("http".to_string(), "100.104.128.78".to_string())
        );
    }

    #[test]
    fn builds_clean_ascii_result_markdown() {
        let mut s = SessionState::new("http://example.com".into(), "/tmp/scans".into());
        s.tor_exit_ip = Some("23.129.64.160".into());
        s.ffuf_endpoints.push(FfufEndpoint {
            status: 200,
            length: 123,
            path: "metrics".into(),
            url: "http://example.com/metrics".into(),
        });
        let md = build_result_markdown(&s);
        assert!(md.contains("# Security Scan Report"));
        assert!(md.contains("| 200 | 123 | `metrics` |"));
        assert!(md.is_ascii());
    }

    #[test]
    fn removes_preflight_tailscale_step_cleanly() {
        let mut s = SessionState::new("http://example.com".into(), "/tmp/scans".into());
        assert_eq!(s.stage(StageId::PreFlight).steps.len(), 4);
        s.remove_step(StageId::PreFlight, "tailscale");
        assert_eq!(s.stage(StageId::PreFlight).steps.len(), 3);
        assert!(!s.stage(StageId::PreFlight).steps.iter().any(|st| st.id == "tailscale"));
    }

    #[test]
    fn matches_cms_fingerprints_case_insensitively() {
        let summary = vec![
            "whatweb: http://t [Apache][WordPress 6.5]".to_string(),
            "httpx: http://t [200]".to_string(),
        ];
        assert!(has_fingerprint(&summary, "wordpress"));
        assert!(!has_fingerprint(&summary, "bitrix"));
        assert!(!has_fingerprint(&summary, "gitlab"));
    }

    #[test]
    fn detects_finding_signals_for_stage5_selection() {
        let nuclei = vec![NucleiFinding {
            template_id: "ssrf-detect".into(),
            name: "SSRF Check".into(),
            severity: "high".into(),
            matched_at: "http://t/proxy".into(),
        }];
        let eps = vec![FfufEndpoint {
            status: 403,
            length: 100,
            path: "admin".into(),
            url: "http://t/admin".into(),
        }];
        assert!(has_finding_signal(&nuclei, &[], &[], &eps, &["ssrf"]));
        assert!(has_finding_signal(&nuclei, &[], &[], &eps, &["403", "waf"]));
        assert!(!has_finding_signal(&nuclei, &[], &[], &eps, &["ssti", "jinja"]));
    }
}
