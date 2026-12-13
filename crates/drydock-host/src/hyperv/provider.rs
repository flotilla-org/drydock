//! The module and provider over HCS (see the module's own documentation).
use super::{
    Settings, document, hcs,
    host::{self, BuildFailure, BuildStep, Exit},
    hvsock, vhdx,
};
use crate::{
    kit::{
        self, MIB, Vendor,
        image::{check_prepare, content_name},
    },
    module::*,
    vm::{self, check_kernel},
};
use async_trait::async_trait;
use drydock_init::{Bind, Boot, Config};
use drydock_protocol::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};
use tokio::sync::mpsc;

const HYPERV: Vendor = Vendor("Hyper-V");
/// Bumped when the base's layout changes, so bases are made again; and when
/// the init's kernel parameters change, since each base carries the init it
/// was made with and the host's command line must be one it reads.
/// 2: made by the builder VM, with the image's extended attributes.
const BASE_FORMAT: &str = "2";
/// Bumped when templates are made differently, so they are made again: 2,
/// by the builder VM.
const TEMPLATE_FORMAT: &str = "2";
const RECORD: &str = "record.json";
/// The compute system document the VM was made with, read again to restore it.
const DOCUMENT: &str = "system.json";
const ROOT: &str = "root.vhdx";
const WRITABLE: &str = "writable.vhdx";
const DATA: &str = "data.vhdx";
const SAVED: &str = "saved.vmrs";
/// Written once a save is whole: the VM is suspended while it exists.
const SAVED_COMPLETE: &str = "saved.complete";
/// How the VM last ended, as HCS reported it.
const EXIT: &str = "exit.json";
/// Capabilities the agent's bounding set leaves out: rebooting is the init's,
/// and the guest kernel loads no modules.
const CAP_SYS_MODULE: u32 = 16;
const CAP_SYS_BOOT: u32 = 22;
const AGENT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// The most vCPUs one request may ask for. Hyper-V allows more per VM; this
/// bounds what one vessel can take of the host.
const MAX_CPUS: f64 = 64.0;
/// The builder VM's size: mke2fs needs little memory, even for a large base.
const BUILDER_CPUS: u32 = 2;
const BUILDER_MEMORY_MIB: u64 = 1024;
/// The most of a builder's console kept while it runs: its end.
const CONSOLE_KEPT: usize = 1 << 20;

pub struct HyperVModule;

/// The builder VMs this process is running, by compute system id: a
/// configure's sweep of left-behind builders passes over them, whichever
/// instance runs them.
static RUNNING_BUILDERS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
/// When this process first configured a Hyper-V instance: a `work` entry
/// changed since then is this process's, in flight, and a sweep keeps it.
static FIRST_CONFIGURED: OnceLock<SystemTime> = OnceLock::new();

/// Holds a builder's id in [`RUNNING_BUILDERS`] while its run lasts,
/// however it ends.
struct Running(String);
impl Running {
    fn new(system: &str) -> Self {
        RUNNING_BUILDERS.lock().unwrap_or_else(PoisonError::into_inner).insert(system.to_owned());
        Self(system.to_owned())
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        RUNNING_BUILDERS.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.0);
    }
}

#[async_trait]
impl Module for HyperVModule {
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
    fn smallest_size(&self) -> Size {
        Size { cpus: 1.0, memory_bytes: 256 * MIB, disk_bytes: Some(64 * MIB) }
    }
    async fn configure(&self, name: &str, config: &ProviderConfiguration, http: Arc<dyn HttpClient>) -> Result<Arc<dyn Provider>> {
        FIRST_CONFIGURED.get_or_init(SystemTime::now);
        let settings = Settings::parse(&json!(config.settings))?;
        let (cache, kernel) = (settings.cache.clone().expect("parsed"), settings.kernel.clone().expect("parsed"));
        let kernel_identity = check_kernel(&kernel).await?;
        let builder = settings.builder.as_ref().expect("parsed");
        vm::check_digest(&builder.path, &builder.sha256).await?;
        for directory in ["bases", "templates", "vms", "work", "quarantine"] {
            std::fs::create_dir_all(cache.join(directory))
                .map_err(|e| refused(format!("cannot make {}: {e}", cache.join(directory).display())))?;
        }
        let (events, received) = mpsc::unbounded_channel();
        let provider = Arc::new(HyperV {
            name: name.to_owned(),
            owner: format!("drydock-hv-{}", &kit::digest(&cache.to_string_lossy())[..8]),
            cache,
            kernel: kernel.path,
            kernel_identity,
            settings,
            http,
            live: Arc::new(Mutex::new(HashMap::new())),
            generation: AtomicU64::new(0),
            events,
            holds: Mutex::new(HashMap::new()),
            readiness: Mutex::new(Readiness::Unknown { reason: "the host has not been checked yet".into() }),
        });
        tokio::spawn(watch(provider.live.clone(), provider.cache.join("vms"), received));
        provider.readopt().await;
        provider.clear_work().await;
        Ok(provider)
    }
}

/// What a VM was made with, kept beside its drives.
#[derive(Clone, Serialize, Deserialize)]
struct Record {
    label: String,
    size: Size,
    platform: Platform,
    prepared: String,
    kernel: String,
    /// The shared files the VM was granted: its kernel, initrd and parents.
    shared: Vec<PathBuf>,
}

/// A compute system this process holds a handle to, and what HCS last said of it.
struct Live {
    system: Arc<hcs::System>,
    /// The VM's id for Hyper-V sockets.
    runtime: windows_sys::core::GUID,
    generation: u64,
    state: State,
}
#[derive(Clone)]
enum State {
    Starting,
    Running,
    Paused,
    /// drydock is ending it: its exit is no news.
    Ending,
    /// HCS reported its exit.
    Exited(Exit),
}

/// The basic properties HCS states of a compute system.
#[derive(Deserialize)]
struct Properties {
    #[serde(rename = "Id", default)]
    id: String,
    #[serde(rename = "RuntimeId", default)]
    runtime_id: String,
    #[serde(rename = "State", default)]
    state: String,
}

type LiveMap = Arc<Mutex<HashMap<String, Live>>>;

pub struct HyperV {
    name: String,
    /// The owner every compute system of this cache is made with.
    owner: String,
    cache: PathBuf,
    kernel: PathBuf,
    kernel_identity: String,
    settings: Settings,
    http: Arc<dyn HttpClient>,
    live: LiveMap,
    generation: AtomicU64,
    events: mpsc::UnboundedSender<hcs::Event>,
    /// One lock per VM id, base and template: a label is made once, a VM's
    /// changes never interleave, and a base or template is built once.
    holds: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    readiness: Mutex<Readiness>,
}

/// Records each compute system's exit as HCS reports it, in memory and in
/// its directory, so it outlives this process. An exit drydock caused, or
/// of a handle since replaced, is no news.
async fn watch(live: LiveMap, vms: PathBuf, mut events: mpsc::UnboundedReceiver<hcs::Event>) {
    while let Some(event) = events.recv().await {
        if event.kind != hcs::SYSTEM_EXITED {
            continue;
        }
        let vm = event.id.rsplit_once('-').map_or(event.id.as_str(), |(_, hex)| hex);
        let id = format!("hv-{vm}");
        let exit: Exit = event.data.as_deref().and_then(|d| serde_json::from_str(d).ok()).unwrap_or_default();
        let news = {
            let mut live = live.lock().unwrap_or_else(PoisonError::into_inner);
            match live.get_mut(&id) {
                Some(entry) if entry.generation == event.generation && !matches!(entry.state, State::Ending) => {
                    entry.state = State::Exited(exit.clone());
                    true
                }
                _ => false,
            }
        };
        if news {
            tracing::info!(%id, exit = %exit.words(), "a Hyper-V VM exited");
            if let Err(error) = tokio::fs::write(vms.join(&id).join(EXIT), serde_json::to_vec(&exit).expect("exit serializes")).await {
                tracing::warn!(%id, %error, "cannot record a Hyper-V VM's exit");
            }
        }
    }
}

fn console_pipe(system: &str) -> String {
    format!(r"\\.\pipe\{system}-com1")
}

/// Reads a builder's console until its VM ends and the pipe closes, keeping
/// the end of what it printed in `kept`.
async fn read_console(mut pipe: tokio::net::windows::named_pipe::NamedPipeClient, kept: Arc<Mutex<String>>) {
    use tokio::io::AsyncReadExt;
    let mut buffer = vec![0u8; 16 * 1024];
    while let Ok(read @ 1..) = pipe.read(&mut buffer).await {
        let mut kept = kept.lock().unwrap_or_else(PoisonError::into_inner);
        kept.push_str(&String::from_utf8_lossy(&buffer[..read]));
        if kept.len() > CONSOLE_KEPT {
            let cut = (kept.len() - CONSOLE_KEPT..kept.len()).find(|i| kept.is_char_boundary(*i)).unwrap_or(kept.len());
            kept.drain(..cut);
        }
    }
}

fn platform() -> Platform {
    Platform::new("linux", "amd64")
}
fn io_failure(doing: impl std::fmt::Display) -> impl FnOnce(std::io::Error) -> ProtocolError {
    move |e| ProtocolError::Internal { reason: format!("Hyper-V module: {doing}"), provider_error: e.to_string() }
}
fn unavailable(reason: impl Into<String>) -> ProtocolError {
    ProtocolError::Unavailable { reason: reason.into(), retry_after: None, provider_error: None }
}
fn not_found() -> ProtocolError {
    ProtocolError::not_found("unknown Hyper-V VM")
}
/// An id is `hv-` and 12 lowercase hex digits, never a path.
fn valid_id(id: &str) -> bool {
    id.strip_prefix("hv-").is_some_and(|hex| hex.len() == 12 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}
fn environment_id(label: &str) -> String {
    format!("hv-{}", &kit::digest(label)[..12])
}
async fn blocking<T: Send + 'static>(doing: &str, work: impl FnOnce() -> std::io::Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| ProtocolError::Internal { reason: format!("Hyper-V module: {doing} stopped"), provider_error: e.to_string() })?
        .map_err(io_failure(doing))
}
/// Writes `bytes` to `path` whole: staged beside it, then renamed.
async fn write_whole(path: &Path, bytes: Vec<u8>) -> Result<()> {
    let staged = path.with_extension("new");
    tokio::fs::write(&staged, bytes).await.map_err(io_failure(format!("writing {}", path.display())))?;
    tokio::fs::rename(&staged, path).await.map_err(io_failure(format!("writing {}", path.display())))
}

impl HyperV {
    async fn hold(&self, key: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = self.holds.lock().unwrap_or_else(PoisonError::into_inner).entry(key.to_owned()).or_default().clone();
        lock.lock_owned().await
    }
    fn dir(&self, id: &str) -> PathBuf {
        self.cache.join("vms").join(id)
    }
    /// The compute system's id: the cache's owner and the VM's id.
    fn system_id(&self, id: &str) -> String {
        format!("{}-{id}", self.owner)
    }
    fn console(&self, id: &str) -> String {
        console_pipe(&self.system_id(id))
    }
    /// The compute system id builders of this cache are made under; each
    /// adds its own random suffix.
    fn builder_prefix(&self) -> String {
        format!("{}-build-", self.owner)
    }
    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }
    fn token(&self, id: &str) -> ResumeToken {
        ResumeToken { token: Secret::new(format!("hyperv:{}:{id}", self.name)) }
    }
    async fn record(&self, id: &str) -> Result<Record> {
        match tokio::fs::read(self.dir(id).join(RECORD)).await {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| ProtocolError::Internal {
                reason: format!("the record of {id} cannot be read"),
                provider_error: e.to_string(),
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(not_found()),
            Err(e) => Err(io_failure(format!("reading the record of {id}"))(e)),
        }
    }
    fn suspended(&self, id: &str) -> bool {
        self.dir(id).join(SAVED_COMPLETE).exists()
    }
    fn live_state(&self, id: &str) -> Option<(State, Arc<hcs::System>, windows_sys::core::GUID)> {
        let live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        live.get(id).map(|l| (l.state.clone(), l.system.clone(), l.runtime))
    }
    fn set_state(&self, id: &str, state: State) {
        if let Some(entry) = self.live.lock().unwrap_or_else(PoisonError::into_inner).get_mut(id) {
            entry.state = state;
        }
    }

    /// Holds `system` as the VM `id`'s, in `state`, and watches its events.
    /// The entry is in place before the watch begins, so an exit reported at
    /// once finds it.
    fn track(&self, id: &str, system: hcs::System, state: State) -> Result<Arc<hcs::System>> {
        let generation = self.generation.fetch_add(1, Ordering::Relaxed);
        let system = Arc::new(system);
        let unknown = windows_sys::core::GUID::from_u128(0);
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.to_owned(), Live { system: system.clone(), runtime: unknown, generation, state });
        if let Err(error) = system.watch(&self.system_id(id), generation, self.events.clone()) {
            self.live.lock().unwrap_or_else(PoisonError::into_inner).remove(id);
            return Err(error);
        }
        Ok(system)
    }

    /// Reads the held VM's runtime id and state from HCS. An exit reported
    /// meanwhile, or drydock's own ending of it, stands.
    async fn learn(&self, id: &str, system: &hcs::System) -> Result<()> {
        let properties = system.properties(Self::seconds(self.settings.query_seconds)).await?;
        let properties: Properties = serde_json::from_str(&properties).map_err(|_| HYPERV.incomplete("properties"))?;
        let runtime = hvsock::parse_guid(&properties.runtime_id).ok_or_else(|| HYPERV.incomplete("properties"))?;
        if let Some(entry) = self.live.lock().unwrap_or_else(PoisonError::into_inner).get_mut(id) {
            entry.runtime = runtime;
            if matches!(entry.state, State::Starting | State::Running | State::Paused) {
                entry.state = match properties.state.as_str() {
                    "Paused" => State::Paused,
                    "Stopped" => State::Exited(Exit { exit_type: Some("Stopped".into()), ..Exit::default() }),
                    _ => State::Running,
                };
            }
        }
        Ok(())
    }

    /// After a restart, VMs are found again: each directory against HCS's
    /// list of this owner's compute systems. A directory whose record cannot
    /// be read is moved to `quarantine`; a compute system of this owner with
    /// no directory is named in the log and left alone.
    async fn readopt(&self) {
        let Ok(mut entries) = tokio::fs::read_dir(self.cache.join("vms")).await else { return };
        let mut placed = Vec::new();
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name().to_string_lossy().into_owned();
            if valid_id(&name) && self.record(&name).await.is_ok() {
                placed.push(name);
                continue;
            }
            let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S");
            let to = self.cache.join("quarantine").join(format!("{name}-{stamp}"));
            match tokio::fs::rename(entry.path(), &to).await {
                Ok(()) => {
                    tracing::warn!(from = %entry.path().display(), to = %to.display(), "quarantined a Hyper-V VM directory drydock cannot place")
                }
                Err(error) => tracing::warn!(path = %entry.path().display(), %error, "cannot quarantine a Hyper-V VM directory"),
            }
        }
        let query = document::owned_by(&self.owner).to_string();
        let listed = match hcs::enumerate(&query, Self::seconds(self.settings.query_seconds)).await {
            Ok(listed) => serde_json::from_str::<Vec<Properties>>(&listed).unwrap_or_default(),
            Err(error) => {
                tracing::warn!(%error, "cannot list this cache's Hyper-V compute systems; none is adopted");
                return;
            }
        };
        for found in listed {
            // A builder left by a process that ended mid-build: its disks are
            // in `work`, cleared next, and it is no environment.
            if found.id.starts_with(&self.builder_prefix()) {
                if RUNNING_BUILDERS.lock().unwrap_or_else(PoisonError::into_inner).contains(&found.id) {
                    continue;
                }
                if let Ok(Some(builder)) = hcs::System::open(&found.id)
                    && let Err(error) = builder.terminate(Self::seconds(self.settings.terminate_seconds)).await
                {
                    tracing::warn!(system = %found.id, %error, "cannot end a left-behind Hyper-V builder VM");
                }
                continue;
            }
            let Some(id) = placed.iter().find(|id| self.system_id(id) == found.id) else {
                tracing::warn!(system = %found.id, "a Hyper-V compute system of this cache has no VM directory; it is left running for the operator");
                continue;
            };
            let adopted = match hcs::System::open(&found.id) {
                Ok(Some(system)) => match self.track(id, system, State::Running) {
                    Ok(system) => self.learn(id, &system).await,
                    Err(error) => Err(error),
                },
                Ok(None) => Ok(()),
                Err(error) => Err(error),
            };
            if let Err(error) = adopted {
                tracing::warn!(%id, %error, "cannot adopt a Hyper-V VM");
            }
        }
    }

    /// One VM as HCS and its directory state it.
    async fn environment(&self, id: &str, record: Record) -> Environment {
        let mut egress = (Enforcement::Advisory, None);
        let mut words = None;
        let (vendor, state) = match self.live_state(id) {
            Some((State::Starting, ..)) => ("starting", kit::starting()),
            Some((State::Running, ..)) => {
                // The document the VM was made with gives it no network adapter.
                egress = (Enforcement::Enforced, Some("no-network-adapter".to_owned()));
                ("running", Observation::Running)
            }
            Some((State::Paused, ..)) => ("paused", kit::stopped(StopCause::PausedByRequest)),
            Some((State::Ending, ..)) => ("ending", kit::stopping()),
            Some((State::Exited(exit), ..)) => {
                words = Some(exit.words());
                ("exited", Observation::Gone { cause: Some(exit.cause()) })
            }
            None if self.suspended(id) => ("saved", kit::stopped(StopCause::SuspendedByRequest)),
            None => match tokio::fs::read(self.dir(id).join(EXIT)).await.ok().and_then(|b| serde_json::from_slice::<Exit>(&b).ok()) {
                Some(exit) => {
                    words = Some(exit.words());
                    ("exited", Observation::Gone { cause: Some(exit.cause()) })
                }
                None => ("no compute system", Observation::Gone { cause: None }),
            },
        };
        let tags = BTreeMap::from([
            ("kernel".to_owned(), record.kernel),
            ("compute_system".to_owned(), self.system_id(id)),
            ("console".to_owned(), self.console(id)),
        ]);
        Environment {
            id: id.to_owned(),
            provider: self.name.clone(),
            label: Some(record.label),
            state,
            granted_size: Some(record.size),
            egress: egress.0,
            platform: Some(record.platform),
            egress_measured: false,
            egress_policy: egress.1,
            timestamp: None,
            vendor: Some(VendorState { state: vendor.to_owned(), reason: words, tags: Some(tags) }),
            mounts: None,
        }
    }
    async fn find(&self, id: &str) -> Result<Environment> {
        if !valid_id(id) {
            return Err(not_found());
        }
        let record = self.record(id).await?;
        Ok(self.environment(id, record).await)
    }

    /// The empty ext4 filesystem of `bytes` as a VHDX, made once per size;
    /// each VM's drive of that size is a child of it.
    async fn template(&self, bytes: u64) -> Result<PathBuf> {
        let path = self.cache.join("templates").join(format!("ext4-{TEMPLATE_FORMAT}-{bytes}.vhdx"));
        let _building = self.hold(&format!("template-{bytes}")).await;
        if path.exists() {
            return Ok(path);
        }
        let work = tempfile::Builder::new()
            .prefix("template-")
            .tempdir_in(self.cache.join("work"))
            .map_err(io_failure("making a work directory"))?;
        let built = work.path().join("empty.vhdx");
        let console = self.build_ext4(work.path(), &built, bytes, None).await?;
        self.copy_back(&built, &path, &console).await?;
        Ok(path)
    }

    /// An ext4 filesystem of `bytes` made on a new VHDX at `target` by a
    /// builder VM, filled from the tar at `tar` with its inode count when
    /// given; the tar's own disk is made beside it in `work`, and the tar
    /// removed. Answers the builder's console.
    async fn build_ext4(&self, work: &Path, target: &Path, bytes: u64, tar: Option<(&Path, u64)>) -> Result<String> {
        self.kernel_unchanged().await?;
        // The builder makes every base: it must still be the file pinned.
        let pinned = self.settings.builder.as_ref().expect("parse requires a builder");
        vm::check_digest(&pinned.path, &pinned.sha256).await?;
        let builder = pinned.path.as_path();
        let (to, size) = (target.to_owned(), bytes);
        blocking("making the builder's target disk", move || vhdx::empty(&to, size)).await?;
        let tar_disk = match tar {
            Some((tar, _)) => {
                let disk = work.join("tar.vhdx");
                let (from, to) = (tar.to_owned(), disk.clone());
                blocking("making the builder's tar disk", move || {
                    vhdx::from_raw(&from, &to)?;
                    std::fs::remove_file(&from)
                })
                .await?;
                Some(disk)
            }
            None => None,
        };
        let mut suffix = [0u8; 6];
        getrandom::fill(&mut suffix)
            .map_err(|e| ProtocolError::Internal { reason: "no random source".into(), provider_error: e.to_string() })?;
        let system = format!("{}{}", self.builder_prefix(), suffix.iter().map(|b| format!("{b:02x}")).collect::<String>());
        let console = console_pipe(&system);
        let command_line = drydock_init::builder::Job { inodes: tar.map(|(_, inodes)| inodes) }.command_line();
        let mut drives = vec![document::Drive { path: target, read_only: false }];
        drives.extend(tar_disk.as_deref().map(|path| document::Drive { path, read_only: true }));
        let vm = document::Vm {
            owner: &self.owner,
            kernel: &self.kernel,
            initrd: Some(builder),
            command_line: &command_line,
            cpus: BUILDER_CPUS,
            memory_mib: BUILDER_MEMORY_MIB,
            drives,
            agent: None,
            console: &console,
            restore: None,
            // Ended by HCS when this process lets go of it, however it does.
            outlives_handle: false,
        };
        let document = vm.document().to_string();
        let granted: Vec<&Path> = [self.kernel.as_path(), builder, target].into_iter().chain(tar_disk.as_deref()).collect();
        let _running = Running::new(&system);
        let ran = match granted.iter().try_for_each(|path| hcs::grant(&system, path)) {
            Ok(()) => self.run_builder(&system, &document, &console).await,
            Err(error) => Err(BuildFailure::new(BuildStep::Boot, format!("granting the builder its files: {error}"), "")),
        };
        for path in granted {
            if let Err(error) = hcs::revoke(&system, path) {
                tracing::debug!(%system, %error, path = %path.display(), "revoking a builder's access");
            }
        }
        if let Some(disk) = tar_disk {
            let _ = tokio::fs::remove_file(disk).await;
        }
        ran.map_err(|failure| failure.error())
    }

    /// Creates and starts the builder `system` from `document`, reads its
    /// console, and waits for its exit, all within `build_seconds`; then
    /// judges the run. Its compute system is ended whatever happens.
    async fn run_builder(&self, system: &str, document: &str, console: &str) -> std::result::Result<String, BuildFailure> {
        use tokio::net::windows::named_pipe::ClientOptions;
        let kept = Arc::new(Mutex::new(String::new()));
        let printed = || kept.lock().unwrap_or_else(PoisonError::into_inner).clone();
        // Aborted once the builder is ended, should its pipe not close.
        let reading: Mutex<Option<tokio::task::AbortHandle>> = Mutex::new(None);
        let spawn_reader = |pipe| {
            let task = tokio::spawn(read_console(pipe, kept.clone()));
            *reading.lock().unwrap_or_else(PoisonError::into_inner) = Some(task.abort_handle());
            task
        };
        let start = Self::seconds(self.settings.start_seconds);
        let run = async {
            let boot =
                |doing: &str, error: &dyn std::fmt::Display| BuildFailure::new(BuildStep::Boot, format!("{doing}: {error}"), &printed());
            let handle = hcs::System::create(system, document, start).await.map_err(|e| boot("creating the builder VM", &e))?;
            let (events, mut exits) = mpsc::unbounded_channel();
            handle.watch(system, 0, events).map_err(|e| boot("watching the builder VM", &e))?;
            // The worker serves COM1's pipe from creation, so all the guest
            // prints is read; it is opened again after start only if not.
            let mut reader = ClientOptions::new().open(console).ok().map(spawn_reader);
            handle.start(start).await.map_err(|e| boot("starting the builder VM", &e))?;
            if reader.is_none() {
                let pipe = ClientOptions::new().open(console).map_err(|e| boot(&format!("opening its console {console}"), &e))?;
                reader = Some(spawn_reader(pipe));
            }
            let exit = loop {
                match exits.recv().await {
                    Some(event) if event.kind == hcs::SYSTEM_EXITED => {
                        break event.data.as_deref().and_then(|d| serde_json::from_str::<Exit>(d).ok()).unwrap_or_default();
                    }
                    Some(_) => continue,
                    None => break Exit::default(),
                }
            };
            // The pipe closes with the VM: what it printed last is read.
            if let Some(reader) = reader {
                let _ = reader.await;
            }
            Ok::<_, BuildFailure>((handle, exit))
        };
        let ran = tokio::time::timeout(Self::seconds(self.settings.build_seconds), run).await;
        if let Ok(Some(handle)) = hcs::System::open(system)
            && let Err(error) = handle.terminate(Self::seconds(self.settings.terminate_seconds)).await
        {
            // Already stopped, or gone with its last handle.
            tracing::debug!(%system, %error, "terminating a builder VM");
        }
        if let Some(reader) = reading.lock().unwrap_or_else(PoisonError::into_inner).take() {
            reader.abort();
        }
        match ran {
            Ok(Ok((_handle, exit))) => host::judge(&printed(), Some(&exit)).map(|()| printed()),
            Ok(Err(failure)) => Err(BuildFailure { console: BuildFailure::new(failure.step, "", &printed()).console, ..failure }),
            Err(_) => host::judge(&printed(), None).map(|()| printed()),
        }
    }

    /// The disk a builder made at `built`, checked fit to be a parent and
    /// stored at `to`.
    async fn copy_back(&self, built: &Path, to: &Path, console: &str) -> Result<()> {
        let checked = built.to_owned();
        let stored = async {
            tokio::task::spawn_blocking(move || vhdx::parent_ready(&checked)).await.map_err(std::io::Error::other)??;
            tokio::fs::rename(built, to).await
        };
        stored.await.map_err(|e| BuildFailure::new(BuildStep::CopyBack, format!("storing {}: {e}", to.display()), console).error())
    }

    /// Refuses a kernel that changed since configure checked it, which every
    /// row reports: a VM boots, restores and builds under that one only.
    async fn kernel_unchanged(&self) -> Result<()> {
        let kernel = self.settings.kernel.as_ref().expect("configure requires a kernel");
        if check_kernel(kernel).await? != self.kernel_identity {
            return Err(refused(format!(
                "the kernel {} or the configuration beside it changed since this instance was configured",
                kernel.path.display()
            )));
        }
        Ok(())
    }

    /// Clears `work` of what a process that ended mid-build or
    /// mid-provision left; the builders it ran are ended already. An entry
    /// changed since this process first configured an instance is in flight
    /// here, as after a reconfigure, and stays. A cache belongs to one
    /// drydock-host at a time (its compute systems' owner is the cache's), so
    /// no other process's work is here.
    async fn clear_work(&self) {
        let Ok(mut entries) = tokio::fs::read_dir(self.cache.join("work")).await else { return };
        let since = *FIRST_CONFIGURED.get_or_init(SystemTime::now);
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();
            match entry.metadata().await.and_then(|m| m.modified()) {
                Ok(changed) if changed < since => {}
                _ => continue,
            }
            let removed = match entry.file_type().await {
                Ok(kind) if kind.is_dir() => tokio::fs::remove_dir_all(&path).await,
                _ => tokio::fs::remove_file(&path).await,
            };
            if let Err(error) = removed {
                tracing::warn!(path = %path.display(), %error, "cannot clear a left-behind work file");
            }
        }
    }

    /// The compute system document of the VM `id`.
    fn document(&self, id: &str, size: &Size, restore: bool) -> Result<serde_json::Value> {
        let dir = self.dir(id);
        let guest = Config {
            hostname: id.to_owned(),
            vsock_port: self.settings.vsock_port,
            upper: "/dev/sdb".into(),
            data: "/dev/sdc".into(),
            binds: vec![
                Bind { source: "home".into(), target: "/home".into() },
                Bind { source: "workspace".into(), target: "/workspace".into() },
            ],
            path: AGENT_PATH.into(),
            nofile: self.settings.nofile,
            capabilities: !((1 << CAP_SYS_MODULE) | (1 << CAP_SYS_BOOT)),
        };
        let command_line = guest.command_line(Boot::HyperV).map_err(|e| refused(format!("the guest's kernel command line: {e}")))?;
        let account = rigging_process::current_user_sid().map_err(io_failure("reading this account's SID"))?;
        let (root, writable, data) = (dir.join(ROOT), dir.join(WRITABLE), dir.join(DATA));
        let console = self.console(id);
        let vm = document::Vm {
            owner: &self.owner,
            kernel: &self.kernel,
            initrd: self.settings.initrd.as_deref(),
            command_line: &command_line,
            // Whole, 1 to 64: provision checked, so the casts are exact.
            cpus: size.cpus as u32,
            memory_mib: size.memory_bytes / MIB,
            // The root is the base's child: written by no guest.
            drives: vec![
                document::Drive { path: &root, read_only: true },
                document::Drive { path: &writable, read_only: false },
                document::Drive { path: &data, read_only: false },
            ],
            agent: Some(document::AgentService { port: self.settings.vsock_port, account: &account }),
            console: &console,
            restore: restore.then(|| dir.join(SAVED)),
            // The VM outlives drydock-host: a restart finds it again.
            outlives_handle: true,
        };
        Ok(vm.document())
    }

    /// Creates and starts the VM's compute system from its stored document,
    /// restoring its saved state when `restore`; adopts it once it runs.
    async fn boot(&self, id: &str, restore: bool) -> Result<()> {
        self.kernel_unchanged().await?;
        let dir = self.dir(id);
        let mut document: serde_json::Value = serde_json::from_slice(
            &tokio::fs::read(dir.join(DOCUMENT)).await.map_err(io_failure(format!("reading the document of {id}")))?,
        )
        .map_err(|_| HYPERV.incomplete("the stored document"))?;
        if restore {
            hcs::grant(&self.system_id(id), &dir.join(SAVED))?;
            document["VirtualMachine"]["RestoreState"] = document::restore_state(&dir.join(SAVED));
        }
        let timeout = Self::seconds(self.settings.start_seconds);
        let system = hcs::System::create(&self.system_id(id), &document.to_string(), timeout).await?;
        let system = self.track(id, system, State::Starting)?;
        let started = async {
            system.start(timeout).await?;
            self.learn(id, &system).await
        };
        if let Err(error) = started.await {
            self.end(id).await;
            return Err(error);
        }
        Ok(())
    }

    /// Terminates the VM's compute system, if this process holds one or HCS
    /// has one by its id, and lets go of it. Its exit is no news.
    async fn end(&self, id: &str) {
        let held = self.live.lock().unwrap_or_else(PoisonError::into_inner).get_mut(id).map(|entry| {
            entry.state = State::Ending;
            entry.system.clone()
        });
        let system = match held {
            Some(system) => Some(system),
            None => hcs::System::open(&self.system_id(id)).ok().flatten().map(Arc::new),
        };
        if let Some(system) = system
            && let Err(error) = system.terminate(Self::seconds(self.settings.terminate_seconds)).await
        {
            // Already stopped, or gone: what follows does not depend on it.
            tracing::debug!(%id, %error, "terminating a Hyper-V VM");
        }
        self.live.lock().unwrap_or_else(PoisonError::into_inner).remove(id);
    }

    /// Every file provision grants the VM: the shared ones, its drives and
    /// its directory.
    fn granted(&self, id: &str, record: &Record) -> Vec<PathBuf> {
        let dir = self.dir(id);
        record.shared.iter().cloned().chain([ROOT, WRITABLE, DATA].map(|name| dir.join(name))).chain([dir]).collect()
    }
    /// Takes back every grant provision made, as far as HCS lets it.
    fn revoke_all(&self, id: &str, record: &Record) {
        for path in self.granted(id, record) {
            if let Err(error) = hcs::revoke(&self.system_id(id), &path) {
                tracing::debug!(%id, %error, path = %path.display(), "revoking a Hyper-V VM's access");
            }
        }
    }

    /// What `refresh_readiness` checks: HCS for this account, and the
    /// kernel, the builder's initramfs and any initrd being files.
    async fn check_host(&self) -> std::result::Result<(), String> {
        let account = rigging_process::current_user_sid().unwrap_or_else(|_| "this account".into());
        let loaded = hcs::loaded();
        let listed = match &loaded {
            Ok(()) => hcs::probe(&document::owned_by(&self.owner).to_string(), Self::seconds(self.settings.query_seconds)).await?,
            Err(_) => 0,
        };
        if let Some(reason) = host::refusal(loaded.as_ref().map(drop).map_err(String::as_str), listed, &account) {
            return Err(reason);
        }
        for file in std::iter::once(&self.kernel).chain(self.settings.builder.as_ref().map(|b| &b.path)).chain(&self.settings.initrd) {
            if !file.is_file() {
                return Err(format!("{} is not a file", file.display()));
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Provider for HyperV {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            workspace_root: "/workspace".into(),
            suspend_resume: true,
            // Suspend saves memory: processes carry on after resume.
            suspend_preserves_memory: Some(true),
            pause: true,
            // No network adapter: nothing leaves the guest but through the
            // agent's capture, guest root included.
            egress: EgressCapability {
                routes: vec![EgressRoute::None, EgressRoute::TransparentProxy],
                model: EgressModel {
                    shapes: vec![EgressShape::DenyAll],
                    enforced: EnforcementSite::OutsideGuest,
                    side_effects: vec![],
                    mutable_while_running: false,
                    sources: vec![
                        "https://learn.microsoft.com/en-us/virtualization/api/hcs/schemareference".into(),
                        "https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/user-guide/make-integration-service".into(),
                    ],
                },
            },
            // The tools go into the base at prepare; the init starts the agent.
            bootstrap: BootstrapRoute::Bake,
            agent: true,
            platforms: vec![platform()],
            image_routes: vec![ImageRoute::RegistryPull {
                auth: RegistryAuthKind::Basic,
                registration: CredentialRegistration::PerRequest,
                digest_references: true,
                tools_layer: ToolsLayer::Provider,
            }],
            exclusive_label: true,
            reach_ways: vec![ReachWay::OutwardExposure],
            // Each instance lists only its own cache's VMs.
            semantics: Semantics { settles: false, idempotent: false, owner_scoped: true, token_is_id: false },
            ..Capabilities::default()
        }
    }
    fn ways_in(&self) -> Vec<WayIn> {
        vec![WayIn::Poll { interval_ms: self.settings.poll_seconds.saturating_mul(1000) }]
    }
    fn operations(&self) -> Operations<'_> {
        Operations { suspend_resume: Some(self), pause: Some(self), ..Operations::default() }
    }
    /// The host is the access: no credential.
    fn readiness(&self, _: &Credentials) -> Readiness {
        self.readiness.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
    async fn refresh_readiness(&self, _: &Credentials) {
        let readiness = match self.check_host().await {
            Ok(()) => Readiness::Ready,
            Err(reason) => Readiness::MissingTool { reason },
        };
        *self.readiness.lock().unwrap_or_else(PoisonError::into_inner) = readiness;
    }
    /// The image and the tools image pulled by digest, their layers applied
    /// into one tar, and that made an ext4 filesystem on a VHDX by a builder
    /// VM, which is the base: once per image digest and platform.
    async fn prepare(&self, r: PrepareRequest, _: &Credentials) -> Result<Prepared> {
        let (_, platform) = check_prepare(HYPERV, &r, &[ImageRouteKind::RegistryPull], &platform())?;
        let id = content_name("hv-base-", 24, &[&r.image_digest, &platform.to_string(), BASE_FORMAT]);
        let base = self.cache.join("bases").join(format!("{id}.vhdx"));
        let prepared = Prepared {
            provider: self.name.clone(),
            id,
            platform: platform.clone(),
            image_digest: r.image_digest.clone(),
            tools_digest: r.tools_digest.clone(),
        };
        let _building = self.hold(&prepared.id).await;
        if base.exists() {
            return Ok(prepared);
        }
        let work = tempfile::Builder::new()
            .prefix("prepare-")
            .tempdir_in(self.cache.join("work"))
            .map_err(io_failure("making a work directory"))?;
        let build =
            vm::BaseBuild { http: self.http.clone(), vendor: "Hyper-V", unpacked_bytes: self.settings.unpacked_bytes, work: work.path() };
        let flat = vm::flatten_base(build, &r, &platform).await?;
        let built = work.path().join("base.vhdx");
        let console = self.build_ext4(work.path(), &built, flat.bytes, Some((&flat.tar, flat.inodes))).await?;
        self.copy_back(&built, &base, &console).await?;
        Ok(prepared)
    }
    /// A directory for the VM with its record, its three drives as children
    /// of the base and the templates, and its compute system document, each
    /// file granted to the VM; then the compute system, created and started.
    /// Answers once HCS says it started.
    async fn provision(&self, r: ProvisionRequest, _: &Credentials) -> ProvisionResult {
        let prepared = &r.prepared;
        let base = self.cache.join("bases").join(format!("{}.vhdx", prepared.id));
        if prepared.provider != self.name || prepared.platform != platform() || !base.is_file() {
            return Err(refused("unknown prepared form: prepare it on this Hyper-V instance first").into());
        }
        match &r.egress {
            EgressRequest::DenyAll { direct } if direct.is_empty() => {}
            EgressRequest::DenyAll { .. } => {
                return Err(refused("a Hyper-V vessel has no network adapter, so it reaches no destination directly; ask for none and capture egress through the agent").into());
            }
            EgressRequest::Open => {
                return Err(refused("a Hyper-V vessel has no network adapter, so its egress cannot be open; ask for deny-all and capture egress through the agent").into());
            }
        }
        if !r.mounts.is_empty() {
            return Err(refused("the Hyper-V module mounts no storage").into());
        }
        let size = &r.size;
        let whole_cpus = size.cpus.is_finite() && size.cpus.fract() == 0.0 && (1.0..=MAX_CPUS).contains(&size.cpus);
        let memory = size.memory_bytes >= 256 * MIB && size.memory_bytes.is_multiple_of(2 * MIB);
        let disk = size.disk_bytes.filter(|d| *d >= 64 * MIB && d.is_multiple_of(MIB));
        let (true, true, Some(disk)) = (whole_cpus, memory, disk) else {
            return Err(refused("Hyper-V vessel size: 1 to 64 whole vCPUs, at least 256 MiB of memory in steps of 2 MiB, and at least 64 MiB of disk (the data drive) in whole MiB").into());
        };
        let id = environment_id(&r.label);
        let _changing = self.hold(&id).await;
        match self.record(&id).await {
            Ok(record) if record.label == r.label => return Ok(Provisioned::Existing(self.find(&id).await?)),
            Ok(_) => return Err(refused(format!("label {:?} collides with the id of another VM; use a different label", r.label)).into()),
            Err(ProtocolError::NotFound { .. }) => {}
            Err(error) => return Err(error.into()),
        }
        let (writable_template, data_template) = (self.template(self.settings.writable_bytes).await?, self.template(disk).await?);
        let dir = self.dir(&id);
        let system = self.system_id(&id);
        let shared: Vec<PathBuf> =
            [&self.kernel, &base, &writable_template, &data_template].into_iter().cloned().chain(self.settings.initrd.clone()).collect();
        let record = Record {
            label: r.label.clone(),
            size: size.clone(),
            platform: platform(),
            prepared: prepared.id.clone(),
            kernel: self.kernel_identity.clone(),
            shared: shared.clone(),
        };
        // Made in `work/` and moved into `vms/` whole, record included: a
        // directory in `vms/` is always a VM, which readopt relies on.
        let staging = self.cache.join("work").join(&id);
        let made = async {
            match tokio::fs::remove_dir_all(&staging).await {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io_failure("clearing a stale staging directory")(e)),
                _ => {}
            }
            tokio::fs::create_dir(&staging).await.map_err(io_failure(format!("making {}", staging.display())))?;
            let drives = [(base.clone(), ROOT), (writable_template, WRITABLE), (data_template, DATA)]
                .map(|(parent, name)| (parent, staging.join(name)));
            blocking("making the VM's drives", move || drives.iter().try_for_each(|(parent, child)| vhdx::differencing(parent, child)))
                .await?;
            // The document names the drives where they will be, in `vms/<id>/`.
            let document = self.document(&id, size, false)?;
            write_whole(&staging.join(DOCUMENT), serde_json::to_vec_pretty(&document).expect("document serializes")).await?;
            write_whole(&staging.join(RECORD), serde_json::to_vec(&record).expect("record serializes")).await?;
            tokio::fs::rename(&staging, &dir).await.map_err(io_failure(format!("moving the VM into {}", dir.display())))?;
            // The worker opens the kernel, the parents and the drives, and
            // writes its saved state into the directory.
            self.granted(&id, &record).iter().try_for_each(|path| hcs::grant(&system, path))
        };
        if let Err(error) = made.await {
            self.revoke_all(&id, &record);
            let _ = tokio::fs::remove_dir_all(&staging).await;
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return Err(error.into());
        }
        let left = |error: ProtocolError| ProvisionFailure::made(error, &self.name, &id);
        self.boot(&id, false).await.map_err(left)?;
        self.find(&id).await.map(Provisioned::Created).map_err(left)
    }
    async fn list(&self, _: &Credentials) -> Result<Vec<Environment>> {
        let mut entries = tokio::fs::read_dir(self.cache.join("vms")).await.map_err(io_failure("listing VMs"))?;
        let mut found = Vec::new();
        while let Some(entry) = entries.next_entry().await.map_err(io_failure("listing VMs"))? {
            let id = entry.file_name().to_string_lossy().into_owned();
            if !valid_id(&id) {
                continue;
            }
            // Being made or removed; or unreadable, until the next restart quarantines it.
            if let Ok(record) = self.record(&id).await {
                found.push(self.environment(&id, record).await);
            }
        }
        found.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(found)
    }
    async fn inspect(&self, id: &str, _: &Credentials) -> Result<Environment> {
        self.find(id).await
    }
    /// The compute system terminated, the VM's access to the shared files
    /// taken back, then its directory removed: its drives, data drive
    /// included, and any saved state.
    async fn destroy(&self, id: &str, _: &Credentials) -> Result<()> {
        if !valid_id(id) {
            return Ok(());
        }
        let _changing = self.hold(id).await;
        self.end(id).await;
        if let Ok(record) = self.record(id).await {
            self.revoke_all(id, &record);
        }
        match tokio::fs::remove_dir_all(self.dir(id)).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io_failure(format!("removing {id}"))(e)),
            _ => Ok(()),
        }
    }
    async fn reach(&self, id: &str, _: &Credentials) -> Result<Reach> {
        if !valid_id(id) || !self.dir(id).join(RECORD).exists() {
            return Err(not_found());
        }
        Ok(Reach::relay(&self.name, id))
    }
    /// A Hyper-V socket to the agent's vsock port in the running VM.
    async fn relay(&self, id: &str, _: &Credentials) -> Result<ByteStream> {
        if !valid_id(id) {
            return Err(not_found());
        }
        let Some((State::Running, _, runtime)) = self.live_state(id) else {
            return Err(unavailable(format!("{id} is not running")));
        };
        let service = hvsock::parse_guid(&document::vsock_service(self.settings.vsock_port)).expect("a GUID");
        let (overall, attempt) =
            (Self::seconds(self.settings.connect_seconds), Duration::from_millis(self.settings.connect_attempt_millis));
        super::connect_within(overall, attempt, |limit| hvsock::connect(runtime, service, limit))
            .await
            .map_err(|e| unavailable(format!("the agent's Hyper-V socket in {id}: {e}")))
    }
}

/// Pause stops the vCPUs; the worker keeps the guest's memory resident.
/// Every Hyper-V socket to the guest resets: drydock reconnects after.
#[async_trait]
impl Pause for HyperV {
    async fn pause(&self, id: &str, _: &Credentials) -> Result<ResumeToken> {
        let _changing = self.hold(id).await;
        self.find(id).await?;
        let Some((State::Running, system, _)) = self.live_state(id) else {
            return Err(refused(format!("{id} is not running")));
        };
        system.pause(Self::seconds(self.settings.pause_seconds)).await?;
        self.set_state(id, State::Paused);
        Ok(self.token(id))
    }
}

#[async_trait]
impl SuspendResume for HyperV {
    /// Paused, its state saved to the VM's directory, then the compute
    /// system terminated: nothing of the VM runs, and the saved state is the
    /// suspended vessel's storage.
    async fn suspend(&self, id: &str, _: &Credentials) -> Result<ResumeToken> {
        let _changing = self.hold(id).await;
        self.find(id).await?;
        let running = matches!(self.live_state(id), Some((State::Running, ..)));
        if self.suspended(id) && !running {
            // A save is whole; an earlier suspend may have failed to end the
            // compute system after it, which then stayed paused.
            self.end(id).await;
            return Ok(self.token(id));
        }
        let (was_running, system) = match self.live_state(id) {
            Some((State::Running, system, _)) => (true, system),
            Some((State::Paused, system, _)) => (false, system),
            _ => return Err(refused(format!("{id} is not running, so there is nothing to save"))),
        };
        let dir = self.dir(id);
        // A marker a resume could not remove describes a state this VM has left.
        match tokio::fs::remove_file(dir.join(SAVED_COMPLETE)).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io_failure("removing a stale saved state's marker")(e)),
            _ => {}
        }
        if was_running {
            system.pause(Self::seconds(self.settings.pause_seconds)).await?;
            self.set_state(id, State::Paused);
        }
        let options = document::save_options(&dir.join(SAVED)).to_string();
        if let Err(error) = system.save(&options, Self::seconds(self.settings.save_seconds)).await {
            // Give back the VM as it was: running if it ran, paused if paused.
            // A save that timed out may still be running in HCS; then the
            // resume is refused as an invalid state, the VM stays paused, and
            // the save file, held open by the worker, outlives the removal
            // below until destroy. No marker is written, so the VM is not
            // reported suspended.
            if was_running {
                match system.resume(Self::seconds(self.settings.pause_seconds)).await {
                    Ok(()) => self.set_state(id, State::Running),
                    Err(resume_error) => {
                        tracing::warn!(%id, error = %resume_error, "a VM whose save failed could not be resumed; it stays paused")
                    }
                }
            }
            let _ = tokio::fs::remove_file(dir.join(SAVED)).await;
            return Err(error);
        }
        tokio::fs::write(dir.join(SAVED_COMPLETE), b"").await.map_err(io_failure("marking the saved state whole"))?;
        let _ = tokio::fs::remove_file(dir.join(EXIT)).await;
        self.end(id).await;
        Ok(self.token(id))
    }
    /// A paused VM continues; a suspended one is created again from its
    /// document, restoring its saved state, and the saved state is let go.
    async fn resume(&self, id: &str, token: ResumeToken, _: &Credentials) -> Result<()> {
        if token != self.token(id) {
            return Err(refused("invalid resume token for this provider/environment"));
        }
        let _changing = self.hold(id).await;
        self.find(id).await?;
        let dir = self.dir(id);
        match self.live_state(id) {
            Some((State::Paused, system, _)) => {
                // A save left by a suspend that could not end the compute
                // system goes stale as soon as the VM runs again.
                // Best-effort: suspend clears a marker left on a running VM.
                for stale in [SAVED_COMPLETE, SAVED] {
                    match tokio::fs::remove_file(dir.join(stale)).await {
                        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                            tracing::warn!(%id, %error, file = stale, "cannot remove a stale saved state");
                        }
                        _ => {}
                    }
                }
                system.resume(Self::seconds(self.settings.pause_seconds)).await?;
                self.set_state(id, State::Running);
                Ok(())
            }
            None if self.suspended(id) => {
                self.boot(id, true).await?;
                // The VM runs: resume has succeeded. A marker left behind is
                // stale, and suspend saves afresh over it while the VM runs.
                if let Err(error) = tokio::fs::remove_file(dir.join(SAVED_COMPLETE)).await {
                    tracing::warn!(%id, %error, "cannot remove the restored saved state's marker");
                }
                if let Err(error) = tokio::fs::remove_file(dir.join(SAVED)).await {
                    // The worker may hold it open; destroy removes it with the directory.
                    tracing::debug!(%id, %error, "the restored saved state stays until destroy");
                }
                Ok(())
            }
            _ => Err(refused(format!("{id} is neither paused nor suspended"))),
        }
    }
}
