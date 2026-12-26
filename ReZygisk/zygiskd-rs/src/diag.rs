//! Daemon-owned diagnostic counters persisted atomically under the module state directory (`paths::STATE_DIR`).
//! Gives the WebUI accurate companion metrics without relying on external LSPosed logs.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

const DIAG_PATH: &str = concat!(state_dir!(), "/diag.json");
const ZN_STATUS_PATH: &str = concat!(state_dir!(), "/zn_status.json");
const MAX_ZN_STATUS: usize = 32;
const MODULES_DIR: &str = "/data/adb/modules";
const DIAG_FLUSH_MIN_INTERVAL: Duration = Duration::from_secs(1);

static DIAG_WRITE_LOCK: Mutex<Option<Instant>> = Mutex::new(None);
static ZN_STATUS_WRITE_LOCK: Mutex<()> = Mutex::new(());
static ZN_STATUS_DIRTY: AtomicBool = AtomicBool::new(false);

struct ZnModStatus {
    id: String,
    ok: bool,
    detail: String,
}

static ZN_STATUSES: Mutex<Vec<ZnModStatus>> = Mutex::new(Vec::new());

fn sanitize_json(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() && c != '"' && c != '\\')
        .take(160)
        .collect()
}

pub fn format_zn_statuses(items: &[(String, bool, String)]) -> String {
    let mut out = String::from("{");
    for (i, (id, ok, detail)) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&sanitize_json(id));
        out.push_str("\":{\"ok\":");
        out.push(if *ok { '1' } else { '0' });
        out.push_str(",\"detail\":\"");
        out.push_str(&sanitize_json(detail));
        out.push_str("\"}");
    }
    out.push_str("}\n");
    out
}

/// True while the module's directory exists and is neither disabled nor marked for removal.
fn module_present(modules_dir: &Path, id: &str) -> bool {
    if id.is_empty() || id.contains('/') || id == ".." || id == "." {
        return false;
    }
    let dir = modules_dir.join(id);
    dir.is_dir() && !dir.join("disable").exists() && !dir.join("remove").exists()
}

fn prune_statuses(list: &mut Vec<ZnModStatus>, present: impl Fn(&str) -> bool) {
    list.retain(|e| present(&e.id));
}

fn write_private(path: &Path, data: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data.as_bytes())
}

fn write_zn_statuses_locked(snapshot: &[(String, bool, String)]) {
    let json = format_zn_statuses(snapshot);
    let path = Path::new(ZN_STATUS_PATH);
    let tmp = path.with_extension("json.tmp");
    if write_private(&tmp, &json).is_ok() {
        let _ = fs::rename(&tmp, path);
    }
}

fn write_pending_zn_statuses() {
    if !ZN_STATUS_DIRTY.swap(false, Ordering::AcqRel) {
        return;
    }
    // Acquire the disk write lock before snapshotting so concurrent writers cannot
    // overwrite a newer snapshot with an older one.
    let _w = ZN_STATUS_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let snapshot = ZN_STATUSES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .map(|e| (e.id.clone(), e.ok, e.detail.clone()))
        .collect::<Vec<_>>();
    write_zn_statuses_locked(&snapshot);
}

/// Coalesce the burst of status reports at module load into one disk write.
fn schedule_zn_status_write() {
    if ZN_STATUS_DIRTY.swap(true, Ordering::AcqRel) {
        return;
    }
    let spawned = thread::Builder::new()
        .name("zn-status-writer".to_owned())
        .spawn(|| {
            thread::sleep(Duration::from_millis(120));
            write_pending_zn_statuses();
        });
    if let Ok(handle) = spawned {
        crate::track_worker(handle);
    } else {
        write_pending_zn_statuses();
    }
}

pub fn record_zn_status(id: &str, ok: bool, detail: &str) {
    if !module_present(Path::new(MODULES_DIR), id) {
        return;
    }
    {
        let mut g = ZN_STATUSES.lock().unwrap_or_else(|p| p.into_inner());
        prune_statuses(&mut g, |m| module_present(Path::new(MODULES_DIR), m));
        if let Some(e) = g.iter_mut().find(|e| e.id == id) {
            // Keep an error visible: a later ok report from another target must not hide it.
            if !ok || e.ok {
                e.ok = ok;
                e.detail = detail.to_owned();
            }
        } else if g.len() < MAX_ZN_STATUS {
            g.push(ZnModStatus {
                id: id.to_owned(),
                ok,
                detail: detail.to_owned(),
            });
        }
    }
    schedule_zn_status_write();
}

/// Drop statuses of modules that were removed or disabled since they last reported, and
/// rewrite `zn_status.json` if anything changed.
pub fn prune_zn_statuses() {
    {
        let mut g = ZN_STATUSES.lock().unwrap_or_else(|p| p.into_inner());
        let before = g.len();
        prune_statuses(&mut g, |m| module_present(Path::new(MODULES_DIR), m));
        if g.len() == before {
            return;
        }
    }
    schedule_zn_status_write();
}

static DIRECT_OK: AtomicU64 = AtomicU64::new(0);
static DIRECT_FAILED: AtomicU64 = AtomicU64::new(0);
static REJECTS: AtomicU64 = AtomicU64::new(0);
static RESPAWNS: AtomicU64 = AtomicU64::new(0);
static BUSY_RETRIES: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    pub direct: u64,
    pub failed: u64,
    pub rejects: u64,
    pub respawns: u64,
    pub busy_retries: u64,
}

pub fn snapshot() -> Snapshot {
    Snapshot {
        direct: DIRECT_OK.load(Ordering::Relaxed),
        failed: DIRECT_FAILED.load(Ordering::Relaxed),
        rejects: REJECTS.load(Ordering::Relaxed),
        respawns: RESPAWNS.load(Ordering::Relaxed),
        busy_retries: BUSY_RETRIES.load(Ordering::Relaxed),
    }
}

pub fn format_json(s: Snapshot) -> String {
    format!(
        "{{\"direct\":{},\"failed\":{},\"rejects\":{},\"respawns\":{},\"busy_retries\":{}}}\n",
        s.direct, s.failed, s.rejects, s.respawns, s.busy_retries
    )
}

pub fn write_to(path: &Path, s: Snapshot) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    write_private(&tmp, &format_json(s))?;
    fs::rename(&tmp, path)
}

pub fn flush() {
    let mut last = DIAG_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let now = Instant::now();
    if let Some(prev) = *last
        && now.duration_since(prev) < DIAG_FLUSH_MIN_INTERVAL {
            return;
        }
    if write_to(Path::new(DIAG_PATH), snapshot()).is_ok() {
        *last = Some(now);
    }
}

pub fn flush_now() {
    let mut last = DIAG_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if write_to(Path::new(DIAG_PATH), snapshot()).is_ok() {
        *last = Some(Instant::now());
    }
}

pub fn record_direct_ok() {
    DIRECT_OK.fetch_add(1, Ordering::Relaxed);
    flush();
}

pub fn record_direct_failed() {
    DIRECT_FAILED.fetch_add(1, Ordering::Relaxed);
    flush();
}

pub fn record_reject() {
    REJECTS.fetch_add(1, Ordering::Relaxed);
    flush();
}

pub fn record_respawn() {
    RESPAWNS.fetch_add(1, Ordering::Relaxed);
    flush();
}

pub fn record_busy_retry() {
    BUSY_RETRIES.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_to_produces_valid_atomic_json() {
        let dir = std::env::temp_dir().join(format!("zrs-diag-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("diag.json");
        let snap = Snapshot { direct: 4, failed: 1, rejects: 2, respawns: 3, busy_retries: 5 };
        write_to(&path, snap).unwrap();
        let body = fs::read_to_string(&path).unwrap();
        assert_eq!(body, "{\"direct\":4,\"failed\":1,\"rejects\":2,\"respawns\":3,\"busy_retries\":5}\n");
        assert!(!path.with_extension("json.tmp").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zn_status_json_escapes_and_formats() {
        let items = vec![
            ("zygisk_lsposed".to_owned(), true, "api 4".to_owned()),
            ("bad\"mod".to_owned(), false, "dlopen \"err\\\n".to_owned()),
        ];
        assert_eq!(
            format_zn_statuses(&items),
            "{\"zygisk_lsposed\":{\"ok\":1,\"detail\":\"api 4\"},\"badmod\":{\"ok\":0,\"detail\":\"dlopen err\"}}\n"
        );
    }

    #[test]
    fn prunes_removed_and_disabled_modules() {
        let dir = std::env::temp_dir().join(format!("zrs-prune-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for m in ["alive", "off", "doomed"] {
            fs::create_dir_all(dir.join(m)).unwrap();
        }
        fs::write(dir.join("off/disable"), b"").unwrap();
        fs::write(dir.join("doomed/remove"), b"").unwrap();

        let mut list: Vec<ZnModStatus> = ["alive", "off", "doomed", "gone", "../etc", ""]
            .iter()
            .map(|id| ZnModStatus { id: (*id).to_owned(), ok: true, detail: String::new() })
            .collect();
        prune_statuses(&mut list, |m| module_present(&dir, m));
        assert_eq!(list.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), vec!["alive"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
