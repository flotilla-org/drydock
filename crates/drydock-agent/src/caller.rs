//! Processes started for a caller. The agent may hold `CAP_NET_ADMIN` to
//! install its egress table; a caller's process never does, whatever user it
//! runs as, so it cannot change the vessel's network rules.
use drydock_protocol::User;
use tokio::process::Command;

/// Run `command` as `user`, if named, without `CAP_NET_ADMIN`. Where the
/// agent does not hold the capability, this only sets the user.
pub(crate) fn confine(command: &mut Command, user: Option<User>) {
    #[cfg(target_os = "linux")]
    if holds_net_admin() {
        // SAFETY: the closure makes only raw syscalls, through rustix and
        // libc, and allocates nothing, so it is safe between fork and exec.
        unsafe {
            command.pre_exec(move || {
                drop_net_admin()?;
                if let Some(user) = user {
                    become_user(user)?;
                }
                Ok(())
            })
        };
        return;
    }
    if let Some(user) = user {
        command.uid(user.uid).gid(user.gid);
    }
}

#[cfg(target_os = "linux")]
fn holds_net_admin() -> bool {
    rustix::thread::capabilities(None).is_ok_and(|sets| sets.permitted.contains(rustix::thread::CapabilitySet::NET_ADMIN))
}

/// Removed from the bounding set as well, so a root process cannot regain it
/// on exec.
#[cfg(target_os = "linux")]
fn drop_net_admin() -> std::io::Result<()> {
    use rustix::thread::{CapabilitySet, capabilities, set_capabilities};
    rustix::thread::remove_capability_from_bounding_set(CapabilitySet::NET_ADMIN)?;
    match rustix::thread::configure_capability_in_ambient_set(CapabilitySet::NET_ADMIN, false) {
        // A kernel before 4.3 has no ambient set.
        Err(rustix::io::Errno::INVAL) | Ok(()) => {}
        Err(error) => return Err(error.into()),
    }
    let mut sets = capabilities(None)?;
    sets.effective.remove(CapabilitySet::NET_ADMIN);
    sets.permitted.remove(CapabilitySet::NET_ADMIN);
    sets.inheritable.remove(CapabilitySet::NET_ADMIN);
    set_capabilities(None, sets)?;
    Ok(())
}

/// What `Command::uid` and `gid` do. They take effect before `pre_exec`
/// closures run, and a process no longer root cannot drop from the bounding
/// set.
#[cfg(target_os = "linux")]
fn become_user(user: User) -> std::io::Result<()> {
    let check = |result: libc::c_int| if result == -1 { Err(std::io::Error::last_os_error()) } else { Ok(()) };
    // SAFETY: plain syscalls on integers and a null list.
    unsafe {
        check(libc::setgid(user.gid))?;
        // Supplementary groups would otherwise outlive the switch from root.
        if let Err(error) = check(libc::setgroups(0, std::ptr::null()))
            && error.raw_os_error() != Some(libc::EPERM)
        {
            return Err(error);
        }
        check(libc::setuid(user.uid))
    }
}
