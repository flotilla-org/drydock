//! Processes started for a caller. The agent may hold `CAP_NET_ADMIN` to
//! install its egress table; a caller's process never does, whatever user it
//! runs as, so it cannot change the vessel's network rules.
use drydock_protocol::User;
use tokio::process::Command;

/// Run `command` as `user`, if named, without `CAP_NET_ADMIN`. Where the
/// agent neither holds the capability nor could drop it, this only sets the
/// user.
pub(crate) fn confine(command: &mut Command, user: Option<User>) {
    #[cfg(target_os = "linux")]
    if can_pass_on_net_admin() {
        // SAFETY: the closure makes only raw syscalls, through rustix and
        // libc, and allocates nothing, so it is safe between fork and exec.
        // Any change to it must keep it that way.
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

/// Whether a child could end up with `CAP_NET_ADMIN`: the agent holds it, or
/// it is in the bounding set, where a root child regains it on exec, and the
/// agent may drop it from there. An agent with neither has nothing to pass on
/// that it could take away.
#[cfg(target_os = "linux")]
fn can_pass_on_net_admin() -> bool {
    use rustix::thread::{CapabilitySet, capabilities, capability_is_in_bounding_set};
    capabilities(None).is_ok_and(|sets| {
        sets.permitted.contains(CapabilitySet::NET_ADMIN)
            || (sets.effective.contains(CapabilitySet::SETPCAP) && capability_is_in_bounding_set(CapabilitySet::NET_ADMIN).unwrap_or(true))
    })
}

/// Removed from the bounding set as well, so a root process cannot regain it
/// on exec.
#[cfg(target_os = "linux")]
fn drop_net_admin() -> std::io::Result<()> {
    use rustix::thread::{CapabilitySet, capabilities, set_capabilities};
    rustix::thread::remove_capability_from_bounding_set(CapabilitySet::NET_ADMIN)?;
    match rustix::thread::configure_capability_in_ambient_set(CapabilitySet::NET_ADMIN, false) {
        // A kernel before 4.3, which has no ambient set, refuses with EINVAL.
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
