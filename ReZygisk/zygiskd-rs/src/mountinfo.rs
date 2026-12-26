//! `/proc/self/mountinfo` parser and root-mount unmounter (`umount_root`).
//!
//! Replaces the `sscanf`/`realloc`/`strstr` mountinfo parser in `zygiskd/src/utils.c`
//! with bounds-checked, allocation-safe parsing and unit tests.

use crate::sys::umount2;
use std::ffi::CString;

const MNT_DETACH: i32 = 2;

/// Unescape kernel `mangle_path` octal sequences (`\040`, `\011`, `\012`, `\134`).
fn unescape_path(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let (a, b, c) = (bytes[i + 1], bytes[i + 2], bytes[i + 3]);
            if (b'0'..=b'3').contains(&a) && (b'0'..=b'7').contains(&b) && (b'0'..=b'7').contains(&c) {
                let val = ((a - b'0') << 6) | ((b - b'0') << 3) | (c - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_owned())
}

/// Parse `/proc/self/mountinfo` content and return mount targets to unmount in reverse order
/// (innermost/newest mounts first).
pub fn targets_to_unmount(content: &str, source_name: &str, also_worker: bool) -> Vec<String> {
    struct Entry<'a> {
        id: u32,
        root: &'a str,
        target: &'a str,
        fstype: &'a str,
        source: &'a str,
        super_opts: &'a str,
    }

    let mut entries = Vec::new();
    for line in content.lines() {
        let Some((before, after)) = line.split_once(" - ") else { continue };
        let mut pre = before.split_ascii_whitespace();
        let Some(id) = pre.next().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Some(root) = pre.nth(2) else { continue };
        let Some(target) = pre.next() else { continue };

        let mut post = after.split_ascii_whitespace();
        let Some(fstype) = post.next() else { continue };
        let Some(source) = post.next() else { continue };
        let super_opts = post.next().unwrap_or("");

        entries.push(Entry { id, root, target, fstype, source, super_opts });
    }

    // KernelSU may mount the modules image from a loop device; every mount backed by it is ours.
    let ksu_loop_source = (source_name == "KSU")
        .then(|| {
            entries
                .iter()
                .find(|e| e.target == "/data/adb/modules" && e.source.starts_with("/dev/block/loop"))
                .map(|e| e.source)
        })
        .flatten();

    let mut matched: Vec<&Entry> = entries
        .iter()
        .filter(|e| {
            e.source == source_name
                || (also_worker && e.source == "worker")
                || e.target.starts_with("/data/adb/modules")
                || e.root.starts_with("/adb/modules/")
                || (e.fstype == "overlay"
                    && (e.super_opts.contains("/data/adb/modules")
                        || e.super_opts.contains("/adb/modules")))
                || ksu_loop_source.is_some_and(|s| e.source == s)
        })
        .collect();

    // Newest mount first, so a mount is never unmounted before the ones stacked on top of it.
    matched.sort_by_key(|e| std::cmp::Reverse(e.id));
    matched.into_iter().map(|e| unescape_path(e.target)).collect()
}

/// Read `/proc/self/mountinfo` and detach-unmount all root/module mounts in reverse order.
/// Returns `false` only if `/proc/self/mountinfo` cannot be read.
pub fn umount_root(source_name: &str, also_worker: bool) -> bool {
    let Ok(content) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    umount_targets(&content, source_name, also_worker, |target| {
        if let Ok(c_target) = CString::new(target) {
            // SAFETY: c_target is a valid NUL-terminated C string.
            let _ = unsafe { umount2(c_target.as_ptr(), MNT_DETACH) };
        }
    });
    true
}

fn umount_targets(content: &str, source_name: &str, also_worker: bool, mut unmounter: impl FnMut(&str)) {
    for target in targets_to_unmount(content, source_name, also_worker) {
        unmounter(&target);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
10 1 0:1 / / ro,relatime shared:1 - ext4 /dev/block/dm-0 ro
11 10 0:2 / /data/adb/modules/rezygisk-zn rw,relatime shared:2 - overlay KSU rw
12 10 0:3 /adb/modules/foo/system/bin /system/bin/foo ro,relatime - ext4 /dev/block/dm-1 ro
13 10 0:4 / /system/app/Bar rw,relatime - tmpfs worker rw
14 10 0:5 / /system/etc/hosts rw,relatime - ext4 magisk rw
15 10 0:6 / /mnt/with\\040space rw,relatime - tmpfs APatch rw
malformed line without separator
16 10 0:7 / /vendor ro,relatime - ext4 /dev/block/dm-2 ro
";

    #[test]
    fn ksu_matches_source_and_module_paths_in_reverse_order() {
        let got = targets_to_unmount(SAMPLE, "KSU", false);
        assert_eq!(got, vec!["/system/bin/foo", "/data/adb/modules/rezygisk-zn"]);
    }

    #[test]
    fn magisk_also_matches_worker_source() {
        let got = targets_to_unmount(SAMPLE, "magisk", true);
        assert_eq!(
            got,
            vec!["/system/etc/hosts", "/system/app/Bar", "/system/bin/foo", "/data/adb/modules/rezygisk-zn"]
        );
    }

    #[test]
    fn apatch_unescapes_octal_spaces() {
        let got = targets_to_unmount(SAMPLE, "APatch", false);
        assert_eq!(
            got,
            vec!["/mnt/with space", "/system/bin/foo", "/data/adb/modules/rezygisk-zn"]
        );
    }

    #[test]
    fn orders_by_mount_id_not_file_order() {
        let shuffled = "\
30 1 0:1 / /data/adb/modules/a rw - overlay KSU rw
50 1 0:2 / /data/adb/modules/c rw - overlay KSU rw
40 1 0:3 / /data/adb/modules/b rw - overlay KSU rw
";
        let got = targets_to_unmount(shuffled, "KSU", false);
        assert_eq!(
            got,
            vec!["/data/adb/modules/c", "/data/adb/modules/b", "/data/adb/modules/a"]
        );
    }

    #[test]
    fn ksu_loop_module_source_mounts_are_matched() {
        let loop_mounts = "\
10 1 7:1 / /data/adb/modules rw - ext4 /dev/block/loop3 rw
20 1 7:1 /x /system/bin/foo ro - ext4 /dev/block/loop3 ro
30 1 0:9 / /vendor ro - ext4 /dev/block/dm-2 ro
";
        let got = targets_to_unmount(loop_mounts, "KSU", false);
        assert_eq!(got, vec!["/system/bin/foo", "/data/adb/modules"]);
        assert!(targets_to_unmount(loop_mounts, "APatch", false).len() == 1);
    }

    #[test]
    fn umount_targets_invokes_in_reverse_order() {
        let mut seen = Vec::new();
        umount_targets(SAMPLE, "KSU", false, |t| seen.push(t.to_owned()));
        assert_eq!(seen, vec!["/system/bin/foo", "/data/adb/modules/rezygisk-zn"]);
    }
}
