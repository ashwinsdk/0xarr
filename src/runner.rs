use std::future::Future;
use std::path::PathBuf;
use std::process::Stdio;

use futures::future::join_all;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, Semaphore};

const MAX_CONCURRENT_TOOLS: usize = 4;

async fn with_permit<T, F: Future<Output = T>>(sem: &Semaphore, fut: F) -> T {
    let _permit = sem.acquire().await.expect("semaphore closed");
    fut.await
}

use crate::model::{
    classify_log_line, has_finding_signal, has_fingerprint, FfufEndpoint, LogLevel, NucleiFinding,
    StageId, StepStatus, TailscaleState, NMAP_PORTS,
};
use crate::parser::{extract_api_routes, parse_ffuf_json, parse_nuclei_jsonl, parse_tor_check};

#[derive(Debug)]
pub enum RunnerEvent {
    Log(StageId, LogLevel, String),
    StepUpdate {
        stage: StageId,
        step_idx: usize,
        status: StepStatus,
        detail: Option<String>,
    },
    StageStatus {
        stage: StageId,
        status: StepStatus,
    },
    TailscaleUpdated(TailscaleState),
    HideTailscaleStep,
    TorIpUpdated(String),
    LanIsolatedUpdated(bool),
    SpaFallbackUpdated(u64),
    ReconSummary(Vec<String>),
    FfufResults(Vec<FfufEndpoint>),
    MainJsRoutes(Vec<String>),
    EndpointNotes(Vec<String>),
    NucleiResults(Vec<NucleiFinding>),
    VulnNotes(Vec<String>),
    ManualFindings(Vec<String>),
    RequestTailscalePrompt(oneshot::Sender<bool>),
    RequestSudoPassword(oneshot::Sender<Option<String>>),
    StageFinished(StageId),
}

pub struct RunnerContext {
    pub scheme: String,
    pub target: String,
    pub scan_dir: String,
    pub tx: mpsc::UnboundedSender<RunnerEvent>,
    pub sudo_password: Option<String>,
    pub recon_summary: Vec<String>,
    pub nuclei_findings: Vec<NucleiFinding>,
    pub ffuf_endpoints: Vec<FfufEndpoint>,
    pub main_js_routes: Vec<String>,
    pub aggressive_tests: bool,
    pub deep_cors: bool,
}

fn strip_ansi_and_ctrl(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&nc) = chars.peek() {
                    chars.next();
                    if nc.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else if c == '\r' || (c.is_control() && c != '\t') {
            continue;
        } else {
            out.push(c);
        }
    }
    out
}

impl RunnerContext {
    fn base_url(&self) -> String {
        format!("{}://{}", self.scheme, self.target)
    }

    fn log(&self, stage: StageId, level: LogLevel, msg: impl Into<String>) {
        let _ = self.tx.send(RunnerEvent::Log(stage, level, msg.into()));
    }

    fn step(&self, stage: StageId, step_idx: usize, status: StepStatus, detail: Option<String>) {
        let _ = self.tx.send(RunnerEvent::StepUpdate {
            stage,
            step_idx,
            status,
            detail,
        });
    }

    fn stage_status(&self, stage: StageId, status: StepStatus) {
        let _ = self.tx.send(RunnerEvent::StageStatus { stage, status });
    }

    async fn run_cmd(
        &self,
        stage: StageId,
        program: &str,
        args: &[&str],
        stdin_data: Option<&str>,
    ) -> Result<(i32, String, String), String> {
        let cmd_str = if args.is_empty() {
            program.to_string()
        } else {
            format!("{} {}", program, args.join(" "))
        };
        self.log(stage, LogLevel::Debug, format!("$ {cmd_str}"));

        let mut cmd = Command::new(program);
        cmd.args(args)
            .env("TERM", "dumb")
            .env("NO_COLOR", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        if let Some(home) = dirs::home_dir() {
            let current_path = std::env::var("PATH").unwrap_or_default();
            let extra = format!(
                "{}:{}:{}",
                home.join("go/bin").display(),
                home.join(".local/bin").display(),
                current_path
            );
            cmd.env("PATH", extra);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn '{program}': {e}"))?;

        if let Some(input) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(input.as_bytes()).await;
                let _ = stdin.flush().await;
            }
        }

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let tx_out = self.tx.clone();
        let tx_err = self.tx.clone();

        let out_handle = tokio::spawn(async move {
            let mut buf = String::new();
            if let Some(out) = stdout {
                let mut lines = BufReader::new(out).lines();
                while let Ok(Some(raw_line)) = lines.next_line().await {
                    let line = strip_ansi_and_ctrl(&raw_line);
                    if !line.trim().is_empty() {
                        let lvl = classify_log_line(&line);
                        let _ = tx_out.send(RunnerEvent::Log(stage, lvl, line.clone()));
                    }
                    buf.push_str(&line);
                    buf.push('\n');
                }
            }
            buf
        });

        let err_handle = tokio::spawn(async move {
            let mut buf = String::new();
            if let Some(err) = stderr {
                let mut lines = BufReader::new(err).lines();
                while let Ok(Some(raw_line)) = lines.next_line().await {
                    let line = strip_ansi_and_ctrl(&raw_line);
                    if !line.trim().is_empty() {
                        let lvl = classify_log_line(&line);
                        let _ = tx_err.send(RunnerEvent::Log(stage, lvl, line.clone()));
                    }
                    buf.push_str(&line);
                    buf.push('\n');
                }
            }
            buf
        });

        let status = child
            .wait()
            .await
            .map_err(|e| format!("Wait failed for '{program}': {e}"))?;
        let captured_out = out_handle.await.unwrap_or_default();
        let captured_err = err_handle.await.unwrap_or_default();

        Ok((status.code().unwrap_or(-1), captured_out, captured_err))
    }

    async fn run_sudo(&mut self, stage: StageId, args: &[&str]) -> Result<i32, String> {
        let mut non_interactive = vec!["-n"];
        non_interactive.extend_from_slice(args);
        if let Ok((0, _, _)) = self.run_cmd(stage, "sudo", &non_interactive, None).await {
            return Ok(0);
        }

        if self.sudo_password.is_none() {
            let (tx_pw, rx_pw) = oneshot::channel();
            let _ = self.tx.send(RunnerEvent::RequestSudoPassword(tx_pw));
            if let Ok(pw_opt) = rx_pw.await {
                self.sudo_password = pw_opt;
            }
        }

        let Some(pw) = self.sudo_password.clone() else {
            return Err("sudo cancelled by user".to_string());
        };

        let mut with_stdin = vec!["-S", "-p", ""];
        with_stdin.extend_from_slice(args);
        let input = format!("{pw}\n");
        let (code, _, _) = self.run_cmd(stage, "sudo", &with_stdin, Some(&input)).await?;
        Ok(code)
    }
}

pub async fn run_stage(mut ctx: RunnerContext, stage: StageId) {
    ctx.stage_status(stage, StepStatus::Running);
    let _ = tokio::fs::create_dir_all(&ctx.scan_dir).await;

    match stage {
        StageId::PreFlight => run_preflight(&mut ctx).await,
        StageId::Recon => run_recon(&ctx).await,
        StageId::EndpointDiscovery => run_endpoint_discovery(&ctx).await,
        StageId::VulnScanning => run_vuln_scanning(&ctx).await,
        StageId::ManualTests => run_manual_tests(&ctx).await,
        StageId::ServerSideVerification => {
            ctx.log(
                stage,
                LogLevel::Info,
                "Server-Side Verification is manual: check EC2 Nginx, AWS WAF, and Fail2Ban, then mark items done.",
            );
            ctx.step(stage, 0, StepStatus::Running, Some("Awaiting checklist".into()));
        }
        StageId::Cleanup => run_cleanup(&mut ctx).await,
    }

    let _ = ctx.tx.send(RunnerEvent::StageFinished(stage));
}

async fn run_preflight(ctx: &mut RunnerContext) {
    let stage = StageId::PreFlight;

    ctx.step(stage, 0, StepStatus::Running, None);
    let has_tmux = ctx.run_cmd(stage, "tmux", &["has-session", "-t", "aws-test"], None).await;
    match has_tmux {
        Ok((0, _, _)) => {
            ctx.log(stage, LogLevel::Info, "tmux session 'aws-test' already exists ✓");
            ctx.step(stage, 0, StepStatus::Done, Some("aws-test active".into()));
        }
        Ok(_) => match ctx.run_cmd(stage, "tmux", &["new-session", "-d", "-s", "aws-test"], None).await {
            Ok((0, _, _)) => {
                ctx.log(stage, LogLevel::Info, "Created detached tmux session 'aws-test' ✓");
                ctx.step(stage, 0, StepStatus::Done, Some("aws-test created".into()));
            }
            Ok((c, _, _)) => {
                ctx.log(stage, LogLevel::Warn, format!("tmux exited with code {c}"));
                ctx.step(stage, 0, StepStatus::Warn, Some(format!("exit {c}")));
            }
            Err(e) => {
                ctx.log(stage, LogLevel::Error, e);
                ctx.step(stage, 0, StepStatus::Failed, Some("tmux missing".into()));
            }
        },
        Err(e) => {
            ctx.log(stage, LogLevel::Error, e);
            ctx.step(stage, 0, StepStatus::Failed, Some("tmux missing".into()));
        }
    }

    // Check Tailscale state quietly first; ONLY show/prompt if Tailscale is UP
    let ts_is_up = check_tailscale_is_up().await;

    if !ts_is_up {
        let _ = ctx.tx.send(RunnerEvent::HideTailscaleStep);
        let _ = ctx.tx.send(RunnerEvent::TailscaleUpdated(TailscaleState::Down));
    } else {
        let ts_idx = 1;
        ctx.step(stage, ts_idx, StepStatus::Running, Some("Awaiting [y/N]".into()));
        let (tx_ans, rx_ans) = oneshot::channel();
        let _ = ctx.tx.send(RunnerEvent::RequestTailscalePrompt(tx_ans));
        let turn_off = rx_ans.await.unwrap_or(false);
        if turn_off {
            match ctx.run_sudo(stage, &["tailscale", "down"]).await {
                Ok(0) => {
                    let _ = ctx.tx.send(RunnerEvent::TailscaleUpdated(TailscaleState::Down));
                    ctx.log(stage, LogLevel::Info, "Tailscale disabled for test ✓");
                    ctx.step(stage, ts_idx, StepStatus::Done, Some("Tailscale DOWN".into()));
                }
                Ok(c) => {
                    ctx.log(stage, LogLevel::Warn, format!("sudo tailscale down exited {c}"));
                    ctx.step(stage, ts_idx, StepStatus::Warn, Some("Still UP".into()));
                }
                Err(e) => {
                    ctx.log(stage, LogLevel::Warn, format!("Tailscale kept up: {e}"));
                    ctx.step(stage, ts_idx, StepStatus::Warn, Some("Tailscale still up ⚠".into()));
                }
            }
        } else {
            let _ = ctx.tx.send(RunnerEvent::TailscaleUpdated(TailscaleState::Up));
            ctx.log(stage, LogLevel::Warn, "Tailscale kept UP during test ⚠");
            ctx.step(stage, ts_idx, StepStatus::Warn, Some("Tailscale still up ⚠".into()));
        }
    }

    // Use step IDs/indices safely in case the Tailscale step was removed
    let lan_idx = if ts_is_up { 2 } else { 1 };
    let tor_idx = if ts_is_up { 3 } else { 2 };

    let lan_fut = async {
        ctx.step(stage, lan_idx, StepStatus::Running, None);
        match ctx.run_cmd(stage, "ping", &["-c", "1", "-W", "2", "192.168.1.113"], None).await {
            Ok((0, _, _)) => {
                let _ = ctx.tx.send(RunnerEvent::LanIsolatedUpdated(false));
                ctx.log(stage, LogLevel::Warn, "LAN NOT isolated ⚠ (192.168.1.113 reachable)");
                ctx.step(stage, lan_idx, StepStatus::Warn, Some("LAN NOT isolated ⚠".into()));
            }
            Ok(_) => {
                let _ = ctx.tx.send(RunnerEvent::LanIsolatedUpdated(true));
                ctx.log(stage, LogLevel::Info, "LAN isolated ✓");
                ctx.step(stage, lan_idx, StepStatus::Done, Some("LAN isolated ✓".into()));
            }
            Err(e) => {
                ctx.log(stage, LogLevel::Error, e);
                ctx.step(stage, lan_idx, StepStatus::Failed, None);
            }
        }
    };

    let tor_fut = async {
        ctx.step(stage, tor_idx, StepStatus::Running, None);
        match ctx
            .run_cmd(
                stage,
                "proxychains4",
                &["-q", "curl", "-s", "--max-time", "15", "https://check.torproject.org/api/ip"],
                None,
            )
            .await
        {
            Ok((0, out, _)) => {
                if let Some((true, ip)) = parse_tor_check(&out) {
                    let _ = ctx.tx.send(RunnerEvent::TorIpUpdated(ip.clone()));
                    ctx.log(stage, LogLevel::Info, format!("Tor active ✓ Exit IP: {ip}"));
                    ctx.step(stage, tor_idx, StepStatus::Done, Some(format!("Tor active ✓ ({ip})")));
                    ctx.stage_status(stage, StepStatus::Done);
                } else {
                    ctx.log(stage, LogLevel::Error, format!("Tor check failed: {out}"));
                    ctx.step(stage, tor_idx, StepStatus::Failed, Some("Not Tor".into()));
                    ctx.stage_status(stage, StepStatus::Failed);
                }
            }
            Ok((c, _, _)) => {
                ctx.log(stage, LogLevel::Error, format!("Tor check exited {c}"));
                ctx.step(stage, tor_idx, StepStatus::Failed, Some(format!("exit {c}")));
                ctx.stage_status(stage, StepStatus::Failed);
            }
            Err(e) => {
                ctx.log(stage, LogLevel::Error, e);
                ctx.step(stage, tor_idx, StepStatus::Failed, None);
                ctx.stage_status(stage, StepStatus::Failed);
            }
        }
    };

    tokio::join!(lan_fut, tor_fut);
}

async fn run_recon(ctx: &RunnerContext) {
    let stage = StageId::Recon;
    let nmap_out = format!("{}/nmap.txt", ctx.scan_dir);
    let whatweb_out = format!("{}/whatweb.txt", ctx.scan_dir);
    let httpx_out = format!("{}/httpx.txt", ctx.scan_dir);
    let url = ctx.base_url();
    let host_only = ctx.target.split(':').next().unwrap_or(&ctx.target);
    let sem = Semaphore::new(MAX_CONCURRENT_TOOLS);

    let f_nmap = with_permit(&sem, async {
        let mut lines_out = Vec::new();
        ctx.step(stage, 0, StepStatus::Running, None);
        let r1 = ctx
            .run_cmd(
                stage,
                "proxychains4",
                &["nmap", "-sT", "-Pn", "-n", "-p", NMAP_PORTS, "-oN", &nmap_out, host_only],
                None,
            )
            .await;
        match r1 {
            Ok((0, ref out, ref err)) => {
                if out.contains("0 hosts up") || err.contains("No targets were specified") {
                    ctx.step(stage, 0, StepStatus::Failed, Some("0 hosts scanned".into()));
                } else {
                    for line in out.lines() {
                        if line.contains("/tcp") && line.contains("open") {
                            lines_out.push(format!("nmap: {}", line.trim()));
                        }
                    }
                    ctx.step(stage, 0, StepStatus::Done, None);
                }
            }
            _ => mark_simple_step(ctx, stage, 0, r1.map(|(c, _, _)| c)),
        }
        lines_out
    });

    let f_whatweb = with_permit(&sem, async {
        let mut note = None;
        ctx.step(stage, 1, StepStatus::Running, None);
        let r2 = ctx
            .run_cmd(stage, "proxychains4", &["whatweb", "--color=never", &url], None)
            .await;
        match r2 {
            Ok((0, ref out, ref err)) => {
                if err.contains("ERROR Opening") || out.trim().is_empty() {
                    ctx.step(stage, 1, StepStatus::Failed, Some("whatweb error".into()));
                } else {
                    let _ = tokio::fs::write(&whatweb_out, out).await;
                    if let Some(first) = out.lines().next() {
                        note = Some(format!("whatweb: {}", first.trim()));
                    }
                    ctx.step(stage, 1, StepStatus::Done, None);
                }
            }
            _ => mark_simple_step(ctx, stage, 1, r2.map(|(c, _, _)| c)),
        }
        note
    });

    let f_httpx = with_permit(&sem, async {
        let mut lines_out = Vec::new();
        ctx.step(stage, 2, StepStatus::Running, None);
        let r3 = ctx
            .run_cmd(
                stage,
                "httpx",
                &[
                    "-http-proxy",
                    "socks5://127.0.0.1:9050",
                    "-nc",
                    "-silent",
                    "-timeout",
                    "15",
                    "-title",
                    "-tech-detect",
                    "-status-code",
                    "-web-server",
                    "-o",
                    &httpx_out,
                ],
                Some(&format!("{url}\n")),
            )
            .await;
        if let Ok((0, ref out, _)) = r3 {
            for line in out.lines().filter(|l| !l.trim().is_empty()) {
                lines_out.push(format!("httpx: {}", line.trim()));
            }
        }
        mark_simple_step(ctx, stage, 2, r3.map(|(c, _, _)| c));
        lines_out
    });

    let (nmap_lines, whatweb_note, httpx_lines, sh_note, ssl_note, waf_note) = tokio::join!(
        f_nmap,
        f_whatweb,
        f_httpx,
        async { run_optional_tool_bounded(ctx, &sem, stage, 3, "proxychains4", &["shcheck.py", "-d", &url], "shcheck").await },
        async { run_optional_tool_bounded(ctx, &sem, stage, 4, "ssl-checker", &["-H", host_only, "-s", "127.0.0.1:9050", "-p", "-S"], "ssl-checker").await },
        async { run_optional_tool_bounded(ctx, &sem, stage, 5, "proxychains4", &["wafhunter", "-u", &url], "wafhunter").await },
    );

    let mut summary = Vec::new();
    summary.extend(nmap_lines);
    if let Some(n) = whatweb_note {
        summary.push(n);
    }
    summary.extend(httpx_lines);
    for n in [sh_note, ssl_note, waf_note].into_iter().flatten() {
        summary.push(n);
    }

    let _ = ctx.tx.send(RunnerEvent::ReconSummary(summary));
    ctx.stage_status(stage, StepStatus::Done);
}

async fn run_endpoint_discovery(ctx: &RunnerContext) {
    let stage = StageId::EndpointDiscovery;
    let url = ctx.base_url();
    let host_only = ctx.target.split(':').next().unwrap_or(&ctx.target);
    let sem = Semaphore::new(MAX_CONCURRENT_TOOLS);

    let f_spa_and_ffuf = async {
        ctx.step(stage, 0, StepStatus::Running, None);
        let probe_url = format!("{url}/nonexistent-route-check");
        let mut fallback_len = 0u64;
        let spa_res = with_permit(&sem, async {
            ctx.run_cmd(stage, "proxychains4", &["-q", "curl", "-s", "--max-time", "15", &probe_url], None)
                .await
        })
        .await;
        if let Ok((0, out, _)) = spa_res {
            fallback_len = out.len() as u64;
            let _ = ctx.tx.send(RunnerEvent::SpaFallbackUpdated(fallback_len));
            ctx.log(stage, LogLevel::Info, format!("SPA fallback size: {fallback_len} bytes ✓"));
            ctx.step(stage, 0, StepStatus::Done, Some(format!("{fallback_len} bytes")));
        } else {
            ctx.step(stage, 0, StepStatus::Warn, Some("Fallback unknown".into()));
        }

        ctx.step(stage, 1, StepStatus::Running, None);
        let wordlist = find_wordlist();
        if let Some(wl) = wordlist {
            let ffuf_target = format!("{url}/FUZZ");
            let ffuf_out = format!("{}/ffuf.json", ctx.scan_dir);
            let fs_str = fallback_len.to_string();
            let mut args = vec![
                "-x",
                "socks5://127.0.0.1:9050",
                "-s",
                "-timeout",
                "15",
                "-u",
                &ffuf_target,
                "-w",
                &wl,
                "-t",
                "5",
                "-o",
                &ffuf_out,
                "-of",
                "json",
            ];
            if fallback_len > 0 {
                args.extend_from_slice(&["-fs", &fs_str]);
            }
            let res = with_permit(&sem, ctx.run_cmd(stage, "ffuf", &args, None)).await;
            if let Ok(raw) = tokio::fs::read_to_string(&ffuf_out).await {
                if let Ok(parsed) = parse_ffuf_json(&raw) {
                    ctx.log(stage, LogLevel::Info, format!("Parsed {} ffuf endpoints ✓", parsed.len()));
                    let _ = ctx.tx.send(RunnerEvent::FfufResults(parsed));
                }
            }
            mark_simple_step(ctx, stage, 1, res.map(|(c, _, _)| c));
        } else {
            ctx.log(stage, LogLevel::Warn, "SecLists common.txt not found; skipping ffuf");
            ctx.step(stage, 1, StepStatus::Warn, Some("Wordlist missing".into()));
        }
    };

    let f_main_js = with_permit(&sem, async {
        ctx.step(stage, 2, StepStatus::Running, None);
        if let Ok((0, html, _)) = ctx
            .run_cmd(stage, "proxychains4", &["-q", "curl", "-s", "--max-time", "15", &url], None)
            .await
        {
            if let Some(js_name) = find_main_js(&html) {
                let js_url = format!("{url}/{js_name}");
                if let Ok((0, js_body, _)) = ctx
                    .run_cmd(stage, "proxychains4", &["-q", "curl", "-s", "--max-time", "20", &js_url], None)
                    .await
                {
                    let routes = extract_api_routes(&js_body);
                    ctx.log(stage, LogLevel::Info, format!("Extracted {} routes from {js_name} ✓", routes.len()));
                    let _ = ctx.tx.send(RunnerEvent::MainJsRoutes(routes));
                    ctx.step(stage, 2, StepStatus::Done, Some(js_name));
                } else {
                    ctx.step(stage, 2, StepStatus::Failed, Some("Fetch main.js failed".into()));
                }
            } else {
                ctx.step(stage, 2, StepStatus::Warn, Some("No main.js found".into()));
            }
        } else {
            ctx.step(stage, 2, StepStatus::Failed, None);
        }
    });

    let (_, _, n_ps, n_ea, n_sm) = tokio::join!(
        f_spa_and_ffuf,
        f_main_js,
        async { run_optional_tool_bounded(ctx, &sem, stage, 3, "proxychains4", &["paramspider", "-d", host_only], "paramspider").await },
        async { run_optional_tool_bounded(ctx, &sem, stage, 4, "proxychains4", &["endabyss", "-u", &url], "endabyss").await },
        async { run_optional_tool_bounded(ctx, &sem, stage, 5, "proxychains4", &["advanced-sitemap-parser", "-u", &url], "sitemap").await },
    );

    let ep_notes: Vec<String> = [n_ps, n_ea, n_sm].into_iter().flatten().collect();
    let _ = ctx.tx.send(RunnerEvent::EndpointNotes(ep_notes));

    ctx.stage_status(stage, StepStatus::Done);
}

async fn run_vuln_scanning(ctx: &RunnerContext) {
    let stage = StageId::VulnScanning;
    let url = ctx.base_url();
    let nuclei_out = format!("{}/nuclei.jsonl", ctx.scan_dir);
    let nikto_out = format!("{}/nikto.txt", ctx.scan_dir);
    let sem = Semaphore::new(MAX_CONCURRENT_TOOLS);

    let f_nuclei = with_permit(&sem, async {
        ctx.step(stage, 0, StepStatus::Running, None);
        let r1 = ctx
            .run_cmd(
                stage,
                "nuclei",
                &[
                    "-proxy",
                    "socks5://127.0.0.1:9050",
                    "-nc",
                    "-silent",
                    "-timeout",
                    "15",
                    "-u",
                    &url,
                    "-rl",
                    "15",
                    "-severity",
                    "low,medium,high,critical",
                    "-jsonl",
                    "-o",
                    &nuclei_out,
                ],
                None,
            )
            .await;
        if let Ok(raw) = tokio::fs::read_to_string(&nuclei_out).await {
            let findings = parse_nuclei_jsonl(&raw);
            ctx.log(stage, LogLevel::Info, format!("Parsed {} nuclei findings ✓", findings.len()));
            let _ = ctx.tx.send(RunnerEvent::NucleiResults(findings));
        }
        mark_simple_step(ctx, stage, 0, r1.map(|(c, _, _)| c));
    });

    let f_nikto = with_permit(&sem, async {
        ctx.step(stage, 1, StepStatus::Running, None);
        let r2 = ctx
            .run_cmd(
                stage,
                "proxychains4",
                &["nikto", "-h", &url, "-timeout", "5", "-maxtime", "120s", "-nointeractive", "-o", &nikto_out],
                None,
            )
            .await;
        mark_simple_step(ctx, stage, 1, r2.map(|(c, _, _)| c));
    });

    let run_wp = has_fingerprint(&ctx.recon_summary, "wordpress");
    let run_bitrix = has_fingerprint(&ctx.recon_summary, "bitrix");
    let run_gitlab = has_fingerprint(&ctx.recon_summary, "gitlab");

    let f_cmscan = async {
        if run_wp {
            run_optional_tool_bounded(ctx, &sem, stage, 2, "proxychains4", &["cmscan", "-u", &url], "cmscan").await
        } else {
            ctx.step(stage, 2, StepStatus::Skipped, Some("No WordPress".into()));
            None
        }
    };
    let f_creepytrix = async {
        if run_bitrix {
            run_optional_tool_bounded(ctx, &sem, stage, 3, "proxychains4", &["creepytrix", "-u", &url], "creepytrix").await
        } else {
            ctx.step(stage, 3, StepStatus::Skipped, Some("No Bitrix".into()));
            None
        }
    };
    let f_gitlab = async {
        if run_gitlab {
            run_optional_tool_bounded(ctx, &sem, stage, 4, "proxychains4", &["gitlab-cve-scanner", "-u", &url], "gitlab-cve").await
        } else {
            ctx.step(stage, 4, StepStatus::Skipped, Some("No GitLab".into()));
            None
        }
    };

    let (_, _, n_wp, n_bx, n_gl) = tokio::join!(f_nuclei, f_nikto, f_cmscan, f_creepytrix, f_gitlab);
    let cms_notes: Vec<String> = [n_wp, n_bx, n_gl].into_iter().flatten().collect();
    let _ = ctx.tx.send(RunnerEvent::VulnNotes(cms_notes));

    ctx.stage_status(stage, StepStatus::Done);
}

async fn run_manual_tests(ctx: &RunnerContext) {
    let stage = StageId::ManualTests;
    let url = ctx.base_url();
    let sem = Semaphore::new(MAX_CONCURRENT_TOOLS);

    let f_endpoints = with_permit(&sem, async {
        ctx.step(stage, 0, StepStatus::Running, None);
        let paths = ["/rest/admin/application-version", "/metrics", "/robots.txt"];
        let results = join_all(paths.iter().map(|path| {
            let target_url = format!("{url}{path}");
            async move {
                ctx.run_cmd(
                    stage,
                    "curl",
                    &[
                        "--socks5-hostname",
                        "127.0.0.1:9050",
                        "-s",
                        "--max-time",
                        "15",
                        "-w",
                        "\nHTTP_CODE:%{http_code}",
                        &target_url,
                    ],
                    None,
                )
                .await
                .ok()
                .and_then(|(c, out, _)| {
                    if c == 0 {
                        let code = out
                            .lines()
                            .find(|l| l.starts_with("HTTP_CODE:"))
                            .unwrap_or("HTTP_CODE:?");
                        Some(format!("{path} -> {code}"))
                    } else {
                        None
                    }
                })
            }
        }))
        .await;
        ctx.step(stage, 0, StepStatus::Done, None);
        results.into_iter().flatten().collect::<Vec<_>>()
    });

    let sqli_url = format!("{url}/rest/products/search?q=apple%27%20OR%201=1--");
    let f_sqli_waf = with_permit(&sem, async {
        ctx.step(stage, 1, StepStatus::Running, None);
        match ctx
            .run_cmd(stage, "curl", &["--socks5-hostname", "127.0.0.1:9050", "-i", "-s", "--max-time", "15", &sqli_url], None)
            .await
        {
            Ok((0, out, _)) if out.contains("403 Forbidden") => {
                ctx.log(stage, LogLevel::Error, "AWS WAF blocked SQLi probe with 403 Forbidden");
                ctx.step(stage, 1, StepStatus::Done, Some("WAF 403".into()));
                Some("SQLi WAF probe -> 403 Forbidden (blocked by WAF)".into())
            }
            Ok((0, out, _)) => {
                let status_line = out.lines().next().unwrap_or("responded");
                ctx.step(stage, 1, StepStatus::Done, Some("Responded".into()));
                Some(format!("SQLi probe -> {status_line}"))
            }
            Ok((c, _, _)) => {
                ctx.step(stage, 1, StepStatus::Warn, Some(format!("exit {c}")));
                None
            }
            Err(e) => {
                ctx.log(stage, LogLevel::Error, e);
                ctx.step(stage, 1, StepStatus::Failed, None);
                None
            }
        }
    });

    let sqlmap_url = format!("{url}/rest/products/search?q=apple");
    let f_sqlmap = with_permit(&sem, async {
        ctx.step(stage, 2, StepStatus::Running, None);
        let mut sqlmap_args = vec![
            "--tor",
            "--tor-type=SOCKS5",
            "--check-tor",
            "-u",
            &sqlmap_url,
            "--batch",
            "--level=1",
            "--risk=1",
        ];
        let tamper_arg = find_sqlmap_tampers();
        if let Some(ref tampers) = tamper_arg {
            sqlmap_args.push("--tamper");
            sqlmap_args.push(tampers);
        }
        let r3 = ctx.run_cmd(stage, "sqlmap", &sqlmap_args, None).await;
        let note = if let Ok((0, ref out, _)) = r3 {
            if out.to_ascii_lowercase().contains("injectable") {
                Some("sqlmap: parameter reported as injectable".into())
            } else {
                Some("sqlmap: no injectable parameter confirmed (or WAF blocked)".into())
            }
        } else {
            None
        };
        mark_simple_step(ctx, stage, 2, r3.map(|(c, _, _)| c));
        note
    });

    let cors_url = format!("{url}/rest/user/whoami");
    let f_cors = with_permit(&sem, async {
        ctx.step(stage, 3, StepStatus::Running, None);
        let r4 = ctx
            .run_cmd(
                stage,
                "curl",
                &["--socks5-hostname", "127.0.0.1:9050", "-sI", "--max-time", "15", "-H", "Origin: https://evil.example", &cors_url],
                None,
            )
            .await;
        let note = if let Ok((0, ref out, _)) = r4 {
            out.lines()
                .find(|l| l.to_ascii_lowercase().contains("access-control-allow-origin"))
                .map(|acao| format!("CORS: {}", acao.trim()))
        } else {
            None
        };
        mark_simple_step(ctx, stage, 3, r4.map(|(c, _, _)| c));
        note
    });

    let f_cors_proj = async {
        if ctx.deep_cors {
            run_optional_tool_bounded(ctx, &sem, stage, 4, "proxychains4", &["cors-project", "-u", &cors_url], "cors-project").await
        } else {
            ctx.step(stage, 4, StepStatus::Skipped, Some("Needs --deep-cors".into()));
            None
        }
    };

    // Finding-driven verification tool selection (or --aggressive-tests to run all)
    let ssrf_sig = ctx.aggressive_tests
        || has_finding_signal(&ctx.nuclei_findings, &ctx.recon_summary, &ctx.main_js_routes, &ctx.ffuf_endpoints, &["ssrf", "redirect", "proxy", "webhook", "fetch"]);
    let f_ssrf = async {
        if ssrf_sig {
            ctx.log(stage, LogLevel::Info, "Selected SSRFmap based on SSRF/URL-fetch signal");
            run_optional_tool_bounded(ctx, &sem, stage, 5, "proxychains4", &["ssrfmap", "-r", &url], "ssrfmap").await
        } else {
            ctx.step(stage, 5, StepStatus::Skipped, Some("No SSRF signal".into()));
            None
        }
    };

    let ssti_sig = ctx.aggressive_tests
        || has_finding_signal(&ctx.nuclei_findings, &ctx.recon_summary, &ctx.main_js_routes, &ctx.ffuf_endpoints, &["ssti", "template", "jinja", "twig", "freemarker"]);
    let f_ssti = async {
        if ssti_sig {
            ctx.log(stage, LogLevel::Info, "Selected SSTImap based on template/SSTI signal");
            // SSTImap runs in predetermined non-interactive mode by default (explicitly omitting `-i` interactive flag).
            run_optional_tool_bounded(ctx, &sem, stage, 6, "proxychains4", &["sstimap", "-u", &url], "sstimap").await
        } else {
            ctx.step(stage, 6, StepStatus::Skipped, Some("No SSTI signal".into()));
            None
        }
    };

    let csrf_sig = ctx.aggressive_tests
        || has_finding_signal(&ctx.nuclei_findings, &ctx.recon_summary, &ctx.main_js_routes, &ctx.ffuf_endpoints, &["csrf", "xsrf", "cookie", "form", "whoami"]);
    let f_csrf = async {
        if csrf_sig {
            ctx.log(stage, LogLevel::Info, "Selected XSRFProbe based on CSRF/session signal");
            run_optional_tool_bounded(ctx, &sem, stage, 7, "proxychains4", &["xsrfprobe", "-u", &url, "--crawl"], "xsrfprobe").await
        } else {
            ctx.step(stage, 7, StepStatus::Skipped, Some("No CSRF signal".into()));
            None
        }
    };

    let rce_sig = ctx.aggressive_tests
        || has_finding_signal(&ctx.nuclei_findings, &ctx.recon_summary, &ctx.main_js_routes, &ctx.ffuf_endpoints, &["rce", "command", "exec", "cmd", "shell", "eval"]);
    let f_rcekit = async {
        if rce_sig {
            ctx.log(stage, LogLevel::Info, "Selected rcekit based on RCE/command-injection signal");
            run_optional_tool_bounded(ctx, &sem, stage, 8, "proxychains4", &["rcekit", "-u", &url], "rcekit").await
        } else {
            ctx.step(stage, 8, StepStatus::Skipped, Some("No RCE signal".into()));
            None
        }
    };
    let f_commix = async {
        if rce_sig {
            ctx.log(stage, LogLevel::Info, "Selected commix based on RCE/command-injection signal");
            run_optional_tool_bounded(ctx, &sem, stage, 9, "commix", &["--batch", "--tor", "--tor-type=SOCKS5", "-u", &url], "commix").await
        } else {
            ctx.step(stage, 9, StepStatus::Skipped, Some("No cmdi signal".into()));
            None
        }
    };

    let lfi_sig = ctx.aggressive_tests
        || has_finding_signal(&ctx.nuclei_findings, &ctx.recon_summary, &ctx.main_js_routes, &ctx.ffuf_endpoints, &["lfi", "traversal", "redirect", "crlf", "sqli", "xss"]);
    let f_waymap = async {
        if lfi_sig {
            ctx.log(stage, LogLevel::Info, "Selected waymap based on LFI/traversal/web-vuln signal");
            run_optional_tool_bounded(ctx, &sem, stage, 10, "proxychains4", &["waymap", "-u", &url], "waymap").await
        } else {
            ctx.step(stage, 10, StepStatus::Skipped, Some("No web-vuln signal".into()));
            None
        }
    };

    let waf_sig = ctx.aggressive_tests
        || has_finding_signal(&ctx.nuclei_findings, &ctx.recon_summary, &ctx.main_js_routes, &ctx.ffuf_endpoints, &["403", "waf", "cloudflare", "aws", "blocked"]);
    let f_waf_bypass = async {
        if waf_sig {
            ctx.log(stage, LogLevel::Info, "Selected waf-bypass based on WAF/403 signal");
            run_optional_tool_bounded(ctx, &sem, stage, 11, "waf-bypass", &["--host", &url, "--proxy", "socks5://127.0.0.1:9050"], "waf-bypass").await
        } else {
            ctx.step(stage, 11, StepStatus::Skipped, Some("No WAF signal".into()));
            None
        }
    };

    let smuggle_sig = ctx.aggressive_tests
        || has_finding_signal(&ctx.nuclei_findings, &ctx.recon_summary, &ctx.main_js_routes, &ctx.ffuf_endpoints, &["smuggl", "desync", "nginx", "alb", "haproxy"]);
    let f_smuggler = async {
        if smuggle_sig {
            ctx.log(stage, LogLevel::Info, "Selected smuggler based on proxy/ALB/Nginx signal");
            run_optional_tool_bounded(ctx, &sem, stage, 12, "proxychains4", &["smuggler", "-u", &url], "smuggler").await
        } else {
            ctx.step(stage, 12, StepStatus::Skipped, Some("No smuggling signal".into()));
            None
        }
    };

    let f_api_sim = async {
        if ctx.aggressive_tests {
            run_optional_tool_bounded(ctx, &sem, stage, 13, "proxychains4", &["api-attack-simulator", "-u", &url], "api-attack-sim").await
        } else {
            ctx.step(stage, 13, StepStatus::Skipped, Some("Needs --aggressive-tests".into()));
            None
        }
    };
    let f_ratelimit = async {
        if ctx.aggressive_tests {
            run_optional_tool_bounded(ctx, &sem, stage, 14, "proxychains4", &["ratelimit-tester", "-u", &url], "ratelimit-tester").await
        } else {
            ctx.step(stage, 14, StepStatus::Skipped, Some("Needs --aggressive-tests".into()));
            None
        }
    };

    let (
        ep_notes,
        n1,
        n2,
        n3,
        n4,
        n5,
        n6,
        n7,
        n8,
        n9,
        n10,
        n11,
        n12,
        n13,
        n14,
    ) = tokio::join!(
        f_endpoints,
        f_sqli_waf,
        f_sqlmap,
        f_cors,
        f_cors_proj,
        f_ssrf,
        f_ssti,
        f_csrf,
        f_rcekit,
        f_commix,
        f_waymap,
        f_waf_bypass,
        f_smuggler,
        f_api_sim,
        f_ratelimit,
    );

    let mut manual_notes = ep_notes;
    for n in [n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11, n12, n13, n14]
        .into_iter()
        .flatten()
    {
        manual_notes.push(n);
    }

    let _ = ctx.tx.send(RunnerEvent::ManualFindings(manual_notes));
    ctx.stage_status(stage, StepStatus::Done);
}

async fn run_cleanup(ctx: &mut RunnerContext) {
    let stage = StageId::Cleanup;
    ctx.step(stage, 0, StepStatus::Done, Some("Confirmed".into()));

    ctx.step(stage, 1, StepStatus::Running, None);
    if let Some(home) = dirs::home_dir() {
        let hist = home.join(".bash_history");
        let _ = tokio::fs::write(&hist, b"").await;
    }
    ctx.log(stage, LogLevel::Info, "Cleared ~/.bash_history ✓");
    ctx.step(stage, 1, StepStatus::Done, None);

    ctx.step(stage, 2, StepStatus::Running, None);
    let _ = ctx.run_sudo(stage, &["journalctl", "--rotate"]).await;
    match ctx.run_sudo(stage, &["journalctl", "--vacuum-time=1s"]).await {
        Ok(0) => {
            ctx.log(stage, LogLevel::Info, "Vacuumed systemd journal logs ✓");
            ctx.step(stage, 2, StepStatus::Done, None);
        }
        Ok(c) => ctx.step(stage, 2, StepStatus::Warn, Some(format!("exit {c}"))),
        Err(e) => {
            ctx.log(stage, LogLevel::Error, e);
            ctx.step(stage, 2, StepStatus::Failed, None);
        }
    }

    ctx.stage_status(stage, StepStatus::Done);
}

pub async fn check_tailscale_is_up() -> bool {
    let Ok(out) = Command::new("tailscale")
        .arg("status")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .to_ascii_lowercase();
    !(combined.contains("stopped") || combined.contains("not logged in"))
}

pub async fn restore_tailscale_up(sudo_password: Option<&str>) -> Result<(), String> {
    if let Ok(st) = Command::new("sudo")
        .args(["-n", "tailscale", "up"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
    {
        if st.success() {
            return Ok(());
        }
    }
    let Some(pw) = sudo_password else {
        return Err("sudo password required".to_string());
    };
    let mut child = Command::new("sudo")
        .args(["-S", "-p", "", "tailscale", "up"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn sudo tailscale up: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(format!("{pw}\n").as_bytes()).await;
        let _ = stdin.flush().await;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("sudo tailscale up wait failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn mark_simple_step(ctx: &RunnerContext, stage: StageId, idx: usize, res: Result<i32, String>) {
    match res {
        Ok(0) => ctx.step(stage, idx, StepStatus::Done, None),
        Ok(c) => {
            ctx.log(stage, LogLevel::Warn, format!("Command exited with code {c}"));
            ctx.step(stage, idx, StepStatus::Warn, Some(format!("exit {c}")));
        }
        Err(e) => {
            ctx.log(stage, LogLevel::Error, e);
            ctx.step(stage, idx, StepStatus::Failed, Some("not found".into()));
        }
    }
}

async fn run_optional_tool_bounded(
    ctx: &RunnerContext,
    sem: &Semaphore,
    stage: StageId,
    step_idx: usize,
    program: &str,
    args: &[&str],
    label: &str,
) -> Option<String> {
    with_permit(sem, run_optional_tool(ctx, stage, step_idx, program, args, label)).await
}

async fn run_optional_tool(
    ctx: &RunnerContext,
    stage: StageId,
    step_idx: usize,
    program: &str,
    args: &[&str],
    label: &str,
) -> Option<String> {
    ctx.step(stage, step_idx, StepStatus::Running, None);
    match ctx.run_cmd(stage, program, args, None).await {
        Ok((0, out, _)) => {
            let note = out
                .lines()
                .find(|l| !l.trim().is_empty())
                .map(|first| format!("{label}: {}", first.trim()));
            ctx.step(stage, step_idx, StepStatus::Done, None);
            note
        }
        Ok((c, _, _)) => {
            ctx.log(stage, LogLevel::Warn, format!("{label} exited with code {c}"));
            ctx.step(stage, step_idx, StepStatus::Warn, Some(format!("exit {c}")));
            None
        }
        Err(e) => {
            ctx.log(stage, LogLevel::Warn, format!("{label} unavailable: {e}"));
            ctx.step(stage, step_idx, StepStatus::Skipped, Some("not installed".into()));
            None
        }
    }
}

fn find_sqlmap_tampers() -> Option<String> {
    let home = dirs::home_dir()?;
    let dir = home.join(".local/share/0xarr-tools/sqlmap-tamper-collection");
    if !dir.is_dir() {
        return None;
    }
    let mut scripts = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("py") {
                scripts.push(p.to_string_lossy().to_string());
            }
        }
    }
    if scripts.is_empty() {
        None
    } else {
        scripts.sort();
        Some(scripts.join(","))
    }
}

fn find_wordlist() -> Option<String> {
    let mut candidates = Vec::new();
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join("wordlists/SecLists/Discovery/Web-Content/common.txt"));
    }
    candidates.push(PathBuf::from("/usr/share/seclists/Discovery/Web-Content/common.txt"));
    candidates.push(PathBuf::from("/usr/share/wordlists/dirb/common.txt"));
    candidates
        .into_iter()
        .find(|p| p.exists())
        .map(|p| p.to_string_lossy().to_string())
}

fn find_main_js(html: &str) -> Option<String> {
    for token in html.split('"') {
        if token.starts_with("main") && token.ends_with(".js") {
            return Some(token.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[tokio::test]
    async fn with_permit_bounds_concurrency_and_preserves_order() {
        let sem = Semaphore::new(MAX_CONCURRENT_TOOLS);
        let active = AtomicUsize::new(0);
        let max_seen = AtomicUsize::new(0);

        let tasks = (0..10usize).map(|idx| {
            let sem_ref = &sem;
            let active_ref = &active;
            let max_ref = &max_seen;
            with_permit(sem_ref, async move {
                let cur = active_ref.fetch_add(1, Ordering::SeqCst) + 1;
                max_ref.fetch_max(cur, Ordering::SeqCst);
                // Reverse sleep duration so earlier indices finish later than later ones
                tokio::time::sleep(Duration::from_millis((10 - idx as u64) * 3)).await;
                active_ref.fetch_sub(1, Ordering::SeqCst);
                idx
            })
        });

        let results = join_all(tasks).await;
        assert_eq!(results, (0..10).collect::<Vec<_>>());
        let observed_max = max_seen.load(Ordering::SeqCst);
        assert!(observed_max <= MAX_CONCURRENT_TOOLS, "exceeded max concurrency: {observed_max}");
        assert!(observed_max >= 2, "expected parallel execution, saw max {observed_max}");
    }
}
