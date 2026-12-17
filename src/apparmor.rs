//! AppArmor: run a child under a named profile.
//!
//! The Kea packages of Debian and Ubuntu attach a profile to
//! `/usr/sbin/kea-dhcp{4,6}` by path. It allows the stock locations only
//! (`/etc/kea`, `/run/kea`, `/var/lib/kea`), so a Kea started on
//! insomnia's paths cannot read its configuration: "Unable to open file
//! /run/insomnia/kea/default/kea-dhcp4.conf". insomnia ships named
//! profiles with its own paths (`/etc/apparmor.d/insomnia-kea`,
//! design/dhcp.md §8.3). The template units ask for them with
//! `AppArmorProfile=`; this module does the same for the one Kea insomnia
//! runs itself, the `-t` check of a configuration before the first start.
//!
//! Nothing here needs libapparmor: a profile for the next `exec` is asked
//! for by writing `exec <profile>` to the task's `attr/apparmor/exec`
//! file, which is all `aa_change_onexec(3)` does.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Whether the kernel's AppArmor is on.
const ENABLED: &str = "/sys/module/apparmor/parameters/enabled";
/// The loaded profiles, one `name (mode)` per line. Root only.
const PROFILES: &str = "/sys/kernel/security/apparmor/profiles";
/// Where a task names the profile of its next `exec`: the AppArmor file,
/// then the one every LSM shared before Linux 5.1.
const ONEXEC: [&str; 2] = [
    "/proc/thread-self/attr/apparmor/exec",
    "/proc/thread-self/attr/exec",
];

/// What the kernel says about a named profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// AppArmor is on and the profile is loaded.
    Loaded,
    /// AppArmor is on and the profile is not loaded: a path-attached
    /// profile of the distribution applies instead.
    Missing,
    /// No AppArmor, or no way to tell (not root).
    Off,
}

/// The state of profile `name`.
pub fn profile(name: &str) -> Profile {
    let on = std::fs::read_to_string(ENABLED).is_ok_and(|s| s.trim() == "Y");
    if !on {
        return Profile::Off;
    }
    match std::fs::read_to_string(PROFILES) {
        Ok(list) if listed(&list, name) => Profile::Loaded,
        Ok(_) => Profile::Missing,
        Err(_) => Profile::Off,
    }
}

/// Whether the kernel's profile list names `name` itself: not a longer
/// name, and not one of its child profiles (`name//child`).
fn listed(list: &str, name: &str) -> bool {
    list.lines()
        .filter_map(|line| line.rsplit_once(" ("))
        .any(|(profile, _)| profile == name)
}

/// Make `command` run under profile `name`. A kernel that refuses (the
/// profile is gone, AppArmor is off) leaves the child as it would have
/// been without this call.
pub fn confine(command: &mut tokio::process::Command, name: &str) {
    let request = format!("exec {name}").into_bytes();
    let files: Vec<CString> = ONEXEC
        .iter()
        .filter_map(|path| CString::new(Path::new(path).as_os_str().as_bytes()).ok())
        .collect();
    // SAFETY: the closure runs in the forked child before `exec`. It
    // only calls open(2), write(2) and close(2) on buffers allocated
    // here, in the parent: no allocation, no lock.
    unsafe {
        command.pre_exec(move || {
            for file in &files {
                let fd = libc::open(file.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    continue;
                }
                let written = libc::write(fd, request.as_ptr().cast(), request.len());
                libc::close(fd);
                if written >= 0 {
                    break;
                }
            }
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_list() {
        let list = "insomnia-kea-dhcp6 (enforce)\n\
                    insomnia-kea-dhcp4//lfc (enforce)\n\
                    kea-dhcp4 (enforce)\n\
                    /usr/bin/man (complain)\n";
        assert!(listed(list, "insomnia-kea-dhcp6"));
        assert!(listed(list, "kea-dhcp4"));
        assert!(listed(list, "/usr/bin/man"));
        // A child profile is not its parent, a suffix is not the name.
        assert!(!listed(list, "insomnia-kea-dhcp4"));
        assert!(!listed(list, "dhcp4"));
        assert!(!listed("", "kea-dhcp4"));
    }

    /// Off AppArmor, or as a user who cannot read the profile list, the
    /// call changes nothing: the child still runs.
    #[tokio::test]
    async fn confine_never_stops_the_child() {
        let mut command = tokio::process::Command::new("true");
        confine(&mut command, "insomnia-no-such-profile");
        assert!(command.status().await.unwrap().success());
    }
}
