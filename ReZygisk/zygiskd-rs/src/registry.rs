use crate::procfs::Proc;

const MAX_TARGETS: usize = 256;
const MAX_HOPS: usize = 8;

#[derive(Clone)]
struct Entry {
    pid: i32,
    start: u64,
    id: String,
}

#[derive(Clone)]
pub struct Registry {
    entries: Vec<Entry>,
}

impl Registry {
    pub const fn new() -> Self {
        Registry { entries: Vec::new() }
    }

    pub fn register(&mut self, pid: i32, id: &str, proc: &dyn Proc) -> bool {
        let start = proc.starttime(pid);
        self.register_snapshot(pid, id, start, proc)
    }

    /// Register with a start time already read outside the caller's lock, so `/proc` I/O does
    /// not have to happen while the registry mutex is held.
    ///
    /// Returns false when nothing was recorded: pid <= 1, no start time (the process is gone), or
    /// the table is full of live targets. A live target is never evicted (RULE-019).
    pub fn register_snapshot(&mut self, pid: i32, id: &str, start: Option<u64>, proc: &dyn Proc) -> bool {
        if pid <= 1 {
            return false;
        }
        let Some(st) = start else { return false };

        // Drop any stale entries for a reused PID (different start time).
        self.entries.retain(|e| e.pid != pid || e.start == st);

        if self.entries.iter().any(|e| e.pid == pid && e.id == id) {
            return true;
        }
        if self.entries.len() >= MAX_TARGETS {
            // Full: drop entries of dead (or pid-reused) processes to make room.
            self.entries.retain(|e| proc.starttime(e.pid) == Some(e.start));
        }
        if self.entries.len() >= MAX_TARGETS {
            return false;
        }
        self.entries.push(Entry { pid, start: st, id: id.to_owned() });
        true
    }

    /// True if `(pid, id)` is registered for a live process (starttime verified).
    pub fn has_live_id(&self, pid: i32, id: &str, proc: &dyn Proc) -> bool {
        self.entries
            .iter()
            .any(|e| e.pid == pid && e.id == id && e.start != 0 && proc.starttime(pid) == Some(e.start))
    }

    /// True if `pid` or an ancestor (<= MAX_HOPS) is a live target registered for `id`.
    pub fn in_target_tree_for_id(&self, mut pid: i32, id: &str, proc: &dyn Proc) -> bool {
        for _ in 0..MAX_HOPS {
            if pid <= 1 {
                return false;
            }
            if self.has_live_id(pid, id, proc) {
                return true;
            }
            match proc.ppid(pid) {
                Some(p) => pid = p,
                None => return false,
            }
        }
        false
    }

    fn is_live_target(&self, pid: i32, proc: &dyn Proc) -> bool {
        self.entries
            .iter()
            .any(|e| e.pid == pid && e.start != 0 && proc.starttime(pid) == Some(e.start))
    }

    pub fn in_target_tree(&self, mut pid: i32, proc: &dyn Proc) -> bool {
        for _ in 0..MAX_HOPS {
            if pid <= 1 {
                return false;
            }
            if self.is_live_target(pid, proc) {
                return true;
            }
            match proc.ppid(pid) {
                Some(p) => pid = p,
                None => return false,
            }
        }
        false
    }
}

pub fn is_descendant(mut pid: i32, ancestor: i32, proc: &dyn Proc) -> bool {
    for _ in 0..MAX_HOPS {
        if pid <= 1 {
            return false;
        }
        if pid == ancestor {
            return true;
        }
        match proc.ppid(pid) {
            Some(p) => pid = p,
            None => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Fake(HashMap<i32, (i32, u64)>); // pid -> (ppid, start)
    impl Proc for Fake {
        fn ppid(&self, pid: i32) -> Option<i32> { self.0.get(&pid).map(|v| v.0) }
        fn starttime(&self, pid: i32) -> Option<u64> { self.0.get(&pid).map(|v| v.1) }
    }

    #[test]
    fn descendant_of_target_is_accepted() {
        let p = Fake(HashMap::from([(100, (1, 5)), (200, (100, 9)), (300, (200, 11))]));
        let mut r = Registry::new();
        r.register(100, "test", &p);
        assert!(r.in_target_tree(300, &p));
        assert!(!r.in_target_tree(999, &p));
    }

    #[test]
    fn reused_pid_is_rejected() {
        let mut p = Fake(HashMap::from([(100, (1, 5))]));
        let mut r = Registry::new();
        r.register(100, "test", &p);
        p.0.insert(100, (1, 77)); // same pid, new process
        assert!(!r.in_target_tree(100, &p));
    }

    #[test]
    fn hop_limit_and_descendant() {
        let mut m = HashMap::new();
        for i in 0..20 { m.insert(1000 + i, (999 + i, 1)); }
        let p = Fake(m);
        assert!(is_descendant(1003, 1001, &p));
        assert!(!is_descendant(1019, 1001, &p)); // too deep
    }

    #[test]
    fn rule019_full_registry_refuses_new_target_and_keeps_live_ones() {
        // Phase 2 (owner: overwriting a live target is not intended): the 257th live registration
        // is refused and the first 256 stay authorized.
        let m: HashMap<_, _> = (2..400).map(|i| (i, (1, i as u64))).collect();
        let p = Fake(m);
        let mut r = Registry::new();
        for i in 2..258 { assert!(r.register(i, "test", &p), "pid {i} should fit"); }
        assert!(!r.register(300, "test", &p), "table is full of live targets");
        for i in 2..258 { assert!(r.is_live_target(i, &p), "live target {i} was evicted"); }
        assert!(!r.is_live_target(300, &p));
    }

    #[test]
    fn rule019_register_reports_skips() {
        let p = Fake(HashMap::from([(100, (1, 5))]));
        let mut r = Registry::new();
        assert!(r.register(100, "a", &p));
        assert!(r.register(100, "a", &p), "already registered is success");
        assert!(!r.register(1, "a", &p), "pid <= 1 is never registered");
        assert!(!r.register(555, "a", &p), "process without a start time is skipped");
    }

    #[test]
    fn full_registry_prunes_dead_before_evicting_live() {
        // pids 2..258 fill the table; only 2 stays alive, the rest exit.
        let mut alive: HashMap<_, _> = (2..258).map(|i| (i, (1, i as u64))).collect();
        let mut r = Registry::new();
        for i in 2..258 { r.register(i, "test", &Fake(alive.clone())); }
        alive.retain(|&k, _| k == 2);
        alive.insert(1000, (1, 1000));
        assert!(r.register(1000, "test", &Fake(alive.clone())), "dead entries free slots");
        let p = Fake(alive);
        assert!(r.is_live_target(2, &p));
        assert!(r.is_live_target(1000, &p));
    }

    #[test]
    fn registry_keeps_module_ids_and_detects_pid_reuse() {
        let p = Fake(HashMap::from([(100, (1, 5)), (200, (1, 9)), (300, (100, 12))]));
        let mut r = Registry::new();
        r.register(100, "mod_a", &p);
        r.register(200, "mod_b", &p);
        r.register(100, "mod_c", &p);
        // Both modules injected into pid 100 remain authorized (and descendants inherit both).
        assert!(r.has_live_id(100, "mod_a", &p));
        assert!(r.has_live_id(100, "mod_c", &p));
        assert!(r.in_target_tree_for_id(300, "mod_a", &p));
        assert!(r.in_target_tree_for_id(300, "mod_c", &p));
        assert!(r.has_live_id(200, "mod_b", &p));
        assert!(!r.has_live_id(100, "mod_b", &p));
        // PID reuse (different start time) must be rejected.
        let reused = Fake(HashMap::from([(100, (1, 99)), (300, (100, 101))]));
        assert!(!r.has_live_id(100, "mod_a", &reused));
        assert!(!r.in_target_tree_for_id(300, "mod_a", &reused));
    }
}
