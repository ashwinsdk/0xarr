use std::fs;
use std::path::{Path, PathBuf};

use crate::model::{HistoryRecord, LogEntry, SessionState};

pub fn app_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".0xarray")
}

pub fn session_file_path() -> PathBuf {
    app_dir().join("session.json")
}

pub fn history_dir_path() -> PathBuf {
    app_dir().join("history")
}

pub fn default_scan_dir_for(host: &str, run_id: &str) -> String {
    let base = dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("scans");
    let clean_host: String = host
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let folder = if clean_host.is_empty() {
        format!("run_{run_id}")
    } else {
        format!("{clean_host}_{run_id}")
    };
    base.join(folder).to_string_lossy().to_string()
}

pub fn load_session_from(path: &Path) -> Option<SessionState> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<SessionState>(&raw).ok()
}

pub fn load_session() -> Option<SessionState> {
    load_session_from(&session_file_path())
}

pub fn save_session_to(state: &SessionState, path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| format!("serialize session failed: {e}"))?;
    fs::write(&tmp, json).map_err(|e| format!("write tmp session failed: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename session failed: {e}"))?;
    Ok(())
}

pub fn save_session(state: &SessionState) -> Result<(), String> {
    save_session_to(state, &session_file_path())
}

pub fn save_history_record(session: &SessionState, logs: &[LogEntry]) -> Result<(), String> {
    if session.target.trim().is_empty() {
        return Ok(());
    }
    let dir = history_dir_path();
    let safe_target: String = session
        .target
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect();
    let path = dir.join(format!("{}_{}.json", session.run_id, safe_target));
    let record = HistoryRecord {
        session: session.clone(),
        logs: logs.to_vec(),
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(&record)
        .map_err(|e| format!("serialize history failed: {e}"))?;
    fs::write(&tmp, json).map_err(|e| format!("write tmp history failed: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("rename history failed: {e}"))?;
    Ok(())
}

pub fn load_history_records() -> Vec<HistoryRecord> {
    let dir = history_dir_path();
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(rec) = serde_json::from_str::<HistoryRecord>(&raw) {
                    records.push(rec);
                }
            }
        }
    }
    records.sort_by(|a, b| b.session.run_id.cmp(&a.session.run_id));
    records
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{StageId, StepStatus};

    #[test]
    fn generates_unique_scan_dir_per_host_and_run() {
        let d = default_scan_dir_for("sec-lab.elb.amazonaws.com", "20261219-153000");
        assert!(d.ends_with("scans/sec-lab.elb.amazonaws.com_20261219-153000"));
    }

    #[test]
    fn round_trip_session_persistence() {
        let dir = std::env::temp_dir().join(format!("0xarray_test_{}", std::process::id()));
        let file = dir.join("session.json");
        let mut state = SessionState::new("alb.example.com".into(), "/tmp/scans".into());
        state.tor_exit_ip = Some("23.129.64.160".into());
        state.stage_mut(StageId::PreFlight).status = StepStatus::Done;

        save_session_to(&state, &file).expect("save should succeed");
        let loaded = load_session_from(&file).expect("load should succeed");

        assert_eq!(loaded.target, "alb.example.com");
        assert_eq!(loaded.tor_exit_ip.as_deref(), Some("23.129.64.160"));
        assert_eq!(loaded.stage(StageId::PreFlight).status, StepStatus::Done);

        let _ = fs::remove_dir_all(&dir);
    }
}
