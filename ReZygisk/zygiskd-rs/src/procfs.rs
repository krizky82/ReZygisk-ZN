//! /proc access behind a trait so the logic is unit-testable off-device.

pub trait Proc {
    /// Parent pid, or None if the process is gone.
    fn ppid(&self, pid: i32) -> Option<i32>;
    /// Process start time (clock ticks since boot), or None if gone.
    fn starttime(&self, pid: i32) -> Option<u64>;
}

pub struct Real;

impl Proc for Real {
    fn ppid(&self, pid: i32) -> Option<i32> {
        let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        parse_stat_ppid(&s)
    }

    fn starttime(&self, pid: i32) -> Option<u64> {
        let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        parse_starttime(&s)
    }
}

/// Field 4 of /proc/<pid>/stat (after the last ')' which ends comm).
pub fn parse_stat_ppid(stat: &str) -> Option<i32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(4 - 3)?.parse().ok()
}

/// Field 22 of /proc/<pid>/stat. `comm` (field 2) may contain spaces and parentheses, so
/// everything is counted after the LAST ')'.
pub fn parse_starttime(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // After ')' the fields start at field 3 (state).
    rest.split_whitespace().nth(22 - 3)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starttime_and_ppid_handle_odd_comm() {
        let stat = "123 (a b) c) S 77 123 123 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 4242 1000 100 18446744073709551615";
        assert_eq!(parse_starttime(stat), Some(4242));
        assert_eq!(parse_stat_ppid(stat), Some(77));
    }
}
