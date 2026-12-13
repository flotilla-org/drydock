//! What HCS's answers mean to drydock: the reason a host is refused, the
//! protocol error a failed call is, and the cause of a compute system's exit.
//! Pure, so the words are the same on every host the module is built for.
use drydock_protocol::{GoneCause, ProtocolError};
use serde::{Deserialize, Serialize};

/// HRESULTs HCS answers with (`winerror.h`).
pub mod hresult {
    pub const E_ACCESSDENIED: i32 = 0x8007_0005_u32 as i32;
    pub const E_OUTOFMEMORY: i32 = 0x8007_000E_u32 as i32;
    pub const ERROR_NOT_ENOUGH_MEMORY: i32 = 0x8007_0008_u32 as i32;
    pub const ERROR_FILE_NOT_FOUND: i32 = 0x8007_0002_u32 as i32;
    pub const HCS_E_HYPERV_NOT_INSTALLED: i32 = 0x8037_0102_u32 as i32;
    pub const HCS_E_INVALID_STATE: i32 = 0x8037_0105_u32 as i32;
    pub const HCS_E_INVALID_JSON: i32 = 0x8037_010D_u32 as i32;
    pub const HCS_E_SYSTEM_NOT_FOUND: i32 = 0x8037_010E_u32 as i32;
    pub const HCS_E_SYSTEM_ALREADY_EXISTS: i32 = 0x8037_010F_u32 as i32;
    pub const HCS_E_SYSTEM_ALREADY_STOPPED: i32 = 0x8037_0110_u32 as i32;
    pub const HCS_E_SERVICE_NOT_AVAILABLE: i32 = 0x8037_0114_u32 as i32;
    pub const HCS_E_OPERATION_TIMEOUT: i32 = 0x8037_0118_u32 as i32;
    pub const HCS_E_ACCESS_DENIED: i32 = 0x8037_011B_u32 as i32;
    pub const HCS_E_SERVICE_DISCONNECT: i32 = 0x8037_011E_u32 as i32;
}
use hresult::*;

/// HCS's meaning of `hr`, in words, with its code.
pub fn describe(hr: i32) -> String {
    let words = match hr {
        E_ACCESSDENIED | HCS_E_ACCESS_DENIED => "access denied",
        E_OUTOFMEMORY | ERROR_NOT_ENOUGH_MEMORY => "the host is out of memory",
        ERROR_FILE_NOT_FOUND => "a file the compute system names is missing",
        HCS_E_HYPERV_NOT_INSTALLED => "Hyper-V is not installed",
        HCS_E_INVALID_STATE => "the compute system is not in a state that allows the operation",
        HCS_E_INVALID_JSON => "the compute system document is invalid",
        HCS_E_SYSTEM_NOT_FOUND => "no such compute system",
        HCS_E_SYSTEM_ALREADY_EXISTS => "a compute system of that id exists",
        HCS_E_SYSTEM_ALREADY_STOPPED => "the compute system has already stopped",
        HCS_E_SERVICE_NOT_AVAILABLE => "the Host Compute Service (vmcompute) is not running",
        HCS_E_OPERATION_TIMEOUT => "the operation timed out in HCS",
        HCS_E_SERVICE_DISCONNECT => "the Host Compute Service disconnected",
        _ => "",
    };
    match words {
        "" => format!("HRESULT {:#010x}", hr as u32),
        words => format!("{words} (HRESULT {:#010x})", hr as u32),
    }
}

/// Why this host cannot run Hyper-V vessels for `account`, or None: given
/// whether `computecore.dll` loaded (its error if not), and what listing
/// compute systems answered.
pub fn refusal(computecore: Result<(), &str>, enumerate: i32, account: &str) -> Option<String> {
    if let Err(error) = computecore {
        return Some(format!(
            "computecore.dll cannot be loaded ({error}): the Host Compute Service needs Windows 10 1809 or later with the Hyper-V or Virtual Machine Platform feature turned on"
        ));
    }
    match enumerate {
        hr if hr >= 0 => None,
        E_ACCESSDENIED | HCS_E_ACCESS_DENIED => Some(format!(
            "the Host Compute Service refuses {account} ({}): add the account to the Hyper-V Administrators group, then sign in again",
            describe(enumerate)
        )),
        HCS_E_HYPERV_NOT_INSTALLED => Some(format!("{}: turn on the Hyper-V feature and restart", describe(enumerate))),
        HCS_E_SERVICE_NOT_AVAILABLE | HCS_E_SERVICE_DISCONNECT => Some(format!("{}: start the vmcompute service", describe(enumerate))),
        hr => Some(format!("the Host Compute Service cannot list compute systems: {}", describe(hr))),
    }
}

/// A failed HCS call as drydock's error: `doing` names the call and the
/// compute system, `detail` is HCS's result document when it gave one.
pub fn failure(doing: &str, hr: i32, detail: Option<&str>) -> ProtocolError {
    let message = serde_json::from_str::<serde_json::Value>(detail.unwrap_or("null"))
        .ok()
        .and_then(|doc| doc["ErrorMessage"].as_str().map(str::to_owned))
        .or_else(|| detail.filter(|d| !d.is_empty()).map(str::to_owned))
        .unwrap_or_default();
    let reason = format!("HCS {doing}: {}", describe(hr));
    match hr {
        E_ACCESSDENIED | HCS_E_ACCESS_DENIED | HCS_E_INVALID_STATE | HCS_E_SYSTEM_ALREADY_STOPPED | HCS_E_INVALID_JSON => {
            ProtocolError::Refused { reason: if message.is_empty() { reason } else { format!("{reason}: {message}") } }
        }
        HCS_E_SYSTEM_NOT_FOUND => ProtocolError::not_found(reason),
        HCS_E_SERVICE_NOT_AVAILABLE | HCS_E_SERVICE_DISCONNECT | HCS_E_OPERATION_TIMEOUT | E_OUTOFMEMORY | ERROR_NOT_ENOUGH_MEMORY => {
            ProtocolError::Unavailable { reason, retry_after: None, provider_error: (!message.is_empty()).then_some(message) }
        }
        _ => ProtocolError::Internal { reason, provider_error: message },
    }
}

/// HCS's exit status of a compute system (`SystemExitStatus`), as its
/// SystemExited event carries it and `exit.json` keeps it. The shapes below
/// were confirmed on a Windows Hyper-V host in the operator's live run of
/// 2026-12-13.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Exit {
    #[serde(rename = "Status", default)]
    pub status: i32,
    #[serde(rename = "ExitType", default)]
    pub exit_type: Option<String>,
    /// Who ended it and how: `SystemExit`, `WorkerExit` and `GuestCrash`
    /// entries, each with its `Detail` and `Initiator`.
    #[serde(rename = "Attribution", default)]
    pub attribution: Vec<serde_json::Value>,
}
impl Exit {
    /// `GracefulExit` is the guest's own shutdown or reset (the worker stops
    /// on reset): guest_powered_off. `ForcedExit` is a client's terminate,
    /// `hcsdiag kill` included: destroyed_at_provider. Memory the host lacked
    /// is host_out_of_memory. Anything else, a guest crash's `UnexpectedExit`
    /// among them, is vmm_exited with HCS's status as its code.
    pub fn cause(&self) -> GoneCause {
        use hresult::{E_OUTOFMEMORY, ERROR_NOT_ENOUGH_MEMORY};
        match (self.status, self.exit_type.as_deref()) {
            (E_OUTOFMEMORY | ERROR_NOT_ENOUGH_MEMORY, _) => GoneCause::HostOutOfMemory,
            (_, Some("GracefulExit")) => GoneCause::GuestPoweredOff,
            (_, Some("ForcedExit")) => GoneCause::DestroyedAtProvider,
            _ => GoneCause::VmmExited { code: self.status },
        }
    }
    /// The exit in words: its type, who began it and how, and HCS's status.
    pub fn words(&self) -> String {
        let begun = self.attribution.iter().find_map(|entry| {
            let system = &entry["SystemExit"];
            Some(format!("{} by {}", system["Detail"].as_str()?, system["Initiator"].as_str()?))
        });
        let kind = self.exit_type.as_deref().unwrap_or("exited");
        match begun {
            Some(begun) => format!("{kind} ({begun}): {}", describe(self.status)),
            None => format!("{kind}: {}", describe(self.status)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each exit HCS reports reads as its typed cause, with its words: the
    // three documents are as the operator's live run of 2026-12-13 reported
    // them (a guest shutdown, `hcsdiag kill`, and a guest panic by sysrq c).
    #[test]
    fn exits_read_as_their_causes() {
        let exit = |document: serde_json::Value| serde_json::from_value::<Exit>(document).unwrap();
        let shutdown = exit(serde_json::json!({"Status": 0, "ExitType": "GracefulExit", "Attribution": [
            {"SystemExit": {"Detail": "Shutdown", "Initiator": "GuestOS"}},
            {"WorkerExit": {"Detail": "Reset", "Initiator": "GuestOS", "Type": "StoppedOnReset"}}]}));
        assert_eq!(shutdown.cause(), GoneCause::GuestPoweredOff);
        assert!(shutdown.words().starts_with("GracefulExit (Shutdown by GuestOS)"), "{}", shutdown.words());
        let killed = exit(serde_json::json!({"Status": 0, "ExitType": "ForcedExit", "Attribution": [
            {"SystemExit": {"Detail": "Terminate", "Initiator": "Client"}}]}));
        assert_eq!(killed.cause(), GoneCause::DestroyedAtProvider);
        assert!(killed.words().starts_with("ForcedExit (Terminate by Client)"), "{}", killed.words());
        let panicked = exit(serde_json::json!({"Status": -1070137082, "ExitType": "UnexpectedExit", "Attribution": [
            {"SystemExit": {"Detail": "UnexpectedExit", "Initiator": "GuestOS"}},
            {"WorkerExit": {"Detail": "GuestCrash"}},
            {"GuestCrash": {"CrashParameters": [0, 0, 0, 0, 0]}}]}));
        assert_eq!(panicked.cause(), GoneCause::VmmExited { code: -1070137082 });
        assert!(panicked.words().contains("0xc0370106"), "{}", panicked.words());
        let starved = Exit { status: hresult::E_OUTOFMEMORY, exit_type: Some("UnexpectedExit".into()), ..Exit::default() };
        assert_eq!(starved.cause(), GoneCause::HostOutOfMemory);
        // An event with no document still reads, as an exit of unknown kind.
        assert_eq!(exit(serde_json::json!({})).cause(), GoneCause::VmmExited { code: 0 });
    }

    // A host is refused, with what to do, when computecore.dll is missing,
    // when HCS refuses the account, when Hyper-V is not installed, or when
    // the service is down; any other failure is refused with its code; a
    // listing that succeeds refuses nothing.
    #[test]
    fn hosts_are_refused_with_the_reason() {
        let account = "S-1-5-21-1-2-3-1001";
        let missing = refusal(Err("The specified module could not be found."), 0, account).unwrap();
        assert!(missing.contains("could not be found") && missing.contains("Virtual Machine Platform"), "{missing}");
        for denied in [E_ACCESSDENIED, HCS_E_ACCESS_DENIED] {
            let reason = refusal(Ok(()), denied, account).unwrap();
            assert!(reason.contains(account) && reason.contains("Hyper-V Administrators"), "{reason}");
        }
        assert!(refusal(Ok(()), HCS_E_HYPERV_NOT_INSTALLED, account).unwrap().contains("turn on the Hyper-V feature"));
        assert!(refusal(Ok(()), HCS_E_SERVICE_NOT_AVAILABLE, account).unwrap().contains("start the vmcompute service"));
        assert!(refusal(Ok(()), 0x8000_4005_u32 as i32, account).unwrap().contains("HRESULT 0x80004005"));
        assert_eq!(refusal(Ok(()), 0, account), None);
        assert_eq!(refusal(Ok(()), 1, account), None);
    }
}
