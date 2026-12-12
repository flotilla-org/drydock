//! The HCS compute system document (schema 2.1) of one VM: a Linux kernel
//! booted directly, a size HCS holds it to, three drives on one SCSI
//! controller, a COM port for the serial console, Hyper-V sockets open to
//! this account on the agent's service alone, and no network adapter.
//!
//! References: the HCS JSON schema (`ComputeSystem`, `VirtualMachine`,
//! `Chipset.LinuxKernelDirect`, `HvSocket2`, `Scsi`, `ComPort`), in
//! <https://learn.microsoft.com/en-us/virtualization/api/hcs/schemareference>.
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// The service GUID a Linux guest's vsock port is reached at over Hyper-V
/// sockets: the port in the first field of the vsock template.
pub fn vsock_service(port: u32) -> String {
    format!("{port:08x}-facb-11e6-bd58-64006a7986d3")
}

/// One VM, as its document states it.
pub struct Vm<'a> {
    /// Names every compute system of this provider instance, for listing.
    pub owner: &'a str,
    pub kernel: &'a Path,
    pub initrd: Option<&'a Path>,
    pub command_line: &'a str,
    pub cpus: u32,
    pub memory_mib: u64,
    /// The read-only root, the writable drive and the data drive, in LUN order.
    pub drives: [&'a Path; 3],
    pub vsock_port: u32,
    /// The account allowed to reach the agent's service, as a SID.
    pub account: &'a str,
    /// The named pipe behind COM1.
    pub console: &'a str,
    /// A saved state to restore instead of booting.
    pub restore: Option<PathBuf>,
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

impl Vm<'_> {
    pub fn document(&self) -> Value {
        let mut chipset = json!({"KernelFilePath": text(self.kernel), "KernelCmdLine": self.command_line});
        if let Some(initrd) = self.initrd {
            chipset["InitRdPath"] = json!(text(initrd));
        }
        let attachments: serde_json::Map<String, Value> = self
            .drives
            .iter()
            .enumerate()
            // The root is the base's child: written by no guest.
            .map(|(lun, path)| (lun.to_string(), json!({"Type": "VirtualDisk", "Path": text(path), "ReadOnly": lun == 0})))
            .collect();
        // Everyone is refused every service but the agent's, which only this
        // account (and the system) may bind or connect to.
        let refused = "D:P(D;;FA;;;WD)";
        let allowed = format!("D:P(A;;FA;;;SY)(A;;FA;;;{})", self.account);
        let mut vm = json!({
            // A guest reset (its init's reboot, or a panic) ends the VM.
            "StopOnReset": true,
            "Chipset": {"LinuxKernelDirect": chipset},
            // Static memory: no overcommit, no dynamic memory.
            "ComputeTopology": {"Memory": {"SizeInMB": self.memory_mib, "AllowOvercommit": false}, "Processor": {"Count": self.cpus}},
            "Devices": {
                "Scsi": {"0": {"Attachments": attachments}},
                "HvSocket": {"HvSocketConfig": {
                    "DefaultBindSecurityDescriptor": refused,
                    "DefaultConnectSecurityDescriptor": refused,
                    "ServiceTable": {vsock_service(self.vsock_port): {
                        "BindSecurityDescriptor": allowed,
                        "ConnectSecurityDescriptor": allowed,
                        "AllowWildcardBinds": true,
                    }},
                }},
                "ComPorts": {"0": {"NamedPipe": self.console}},
            },
        });
        if let Some(saved) = &self.restore {
            vm["RestoreState"] = restore_state(saved);
        }
        json!({
            "Owner": self.owner,
            "SchemaVersion": {"Major": 2, "Minor": 1},
            // The VM outlives drydock-host: a restart finds it again.
            "ShouldTerminateOnLastHandleClosed": false,
            "VirtualMachine": vm,
        })
    }
}

/// A VM's `RestoreState`: it starts from the state saved at `path`.
pub fn restore_state(path: &Path) -> Value {
    json!({"SaveStateFilePath": text(path)})
}

/// The options of a save to `path`.
pub fn save_options(path: &Path) -> Value {
    json!({"SaveType": "ToFile", "SaveStateFilePath": text(path)})
}

/// The query listing this owner's compute systems.
pub fn owned_by(owner: &str) -> Value {
    json!({"Owners": [owner]})
}
