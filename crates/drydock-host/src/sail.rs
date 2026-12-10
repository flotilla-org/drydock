//! Sail (Sailboxes) translator: each verb is Sail's own operation, and each
//! answer is what Sail said. Waiting, idempotence and ownership are
//! drydockd's, as the declared [`Semantics`] leave them (see `capabilities`).
//! Commands and files go through Sail's management API; drydock reaches the
//! agent's token-gated TCP listener through Sail's port tunnel.
//! API contract: https://docs.sailresearch.com/sailbox-openapi.json (version
//! 2026-10-04); conventions: https://docs.sailresearch.com/sailboxes-http-api.md.
//!
//! Sailboxes carry no labels. Each belongs to an app, and may hold one
//! `external_id` of the caller's, unique among an app's live Sailboxes. The
//! module creates every Sailbox in one app (`app`, by default
//! `drydock-<instance>`) with the label as its `external_id`: the label is read
//! back from it, and a second create of a label returns the first Sailbox. On
//! a shared account the app is the instance's mark: rows in it carry the owner
//! tag, and drydockd filters on it.
use crate::{
    kit::{
        self, GIB, LABEL_TAG, MIB, StateTable, Vendor,
        api::{Api, Auth, Body, EXPLANATION_CHARS, Failure, Text, cut, operation},
        egress::ipv6,
        guest::{Guest, GuestOutput},
        image::{check_prepare, check_prepared},
    },
    module::*,
};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::DateTime;
use drydock_protocol::*;
use drydock_transport::{
    tcp::{self, Token},
    websocket::{self, DialError, TlsDialer, WebSocketDialer, tungstenite::http::HeaderMap},
};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, num::NonZeroU16, sync::Arc, time::Duration};

const SAIL: Vendor = Vendor("Sail");
/// Where drydockd starts the agent's TCP listener in a Sailbox.
const AGENT_PORT: u16 = 7811;
/// Sail ends a tunnel on a message over 1 MiB.
const TUNNEL_FRAME: usize = 1 << 20;
/// A list page: Sail takes at most 100.
const PAGE: usize = 100;
/// Root, in the `uid:gid` form Sail's exec and file `user` take ("0:0"
/// forces root; "root" is resolved through the guest's /etc/passwd).
const ROOT: &str = "0:0";
/// Sail's own API host, which every allowlist leaves reachable.
const API_HOST: &str = "sailbox-api.sailresearch.com";
/// The most entries an allowlist holds.
const ALLOWLIST_ENTRIES: usize = 128;
/// The most characters an `external_id` holds, and a name.
const EXTERNAL_ID_CHARS: usize = 256;
const NAME_CHARS: usize = 128;

/// Sail's statuses. `pausing` is a pause or a sleep in progress; `resuming`
/// is a wake, or Sail moving the Sailbox to another machine. Who stopped or
/// ended a Sailbox is read from `initiated_by` (see [`cause`]). `failed` could
/// not start or cannot come back, and holds until terminated.
const STATES: StateTable = &[
    ("creating", kit::starting()),
    ("running", Observation::Running),
    ("pausing", kit::stopping()),
    ("paused", Observation::Stopped { cause: None }),
    ("sleeping", Observation::Stopped { cause: None }),
    ("resuming", kit::starting()),
    ("terminating", Observation::Transitioning { phase: TransitionPhase::Destroying }),
    ("terminated", Observation::Gone { cause: None }),
    ("failed", Observation::Unknown { reason: UnknownReason::ProviderApiError }),
];

// Sail's wire types (see the API contract above), only the fields read. A
// create's answer is a Sailbox row without its sizes or policy.
#[derive(Deserialize)]
struct Sailbox {
    sailbox_id: Text,
    /// False only when a live Sailbox in the app already held the
    /// `external_id`: the create returned that one.
    created: Option<bool>,
    external_id: Option<String>,
    app_name: Option<String>,
    status: Text,
    reason: Option<String>,
    initiated_by: Option<String>,
    status_changed_at: Option<String>,
    architecture: Option<String>,
    vcpu_count: Option<u64>,
    memory_mib: Option<u64>,
    state_disk_size_gib: Option<u64>,
    error_message: Option<String>,
    egress_policy: Option<Policy>,
}
#[derive(Deserialize)]
struct Policy {
    document: Value,
}
#[derive(Deserialize)]
struct Page {
    data: Vec<Sailbox>,
    has_more: bool,
}
#[derive(Deserialize)]
struct App {
    id: Text,
}
#[derive(Deserialize)]
struct Resumed {
    resume_state: Text,
    error_message: Option<String>,
}
/// One line of an exec's event stream.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Event {
    Stdout {
        data: String,
    },
    Stderr {
        data: String,
    },
    Exit {
        #[serde(default)]
        status: String,
        return_code: Option<i64>,
        #[serde(default)]
        timed_out: bool,
        #[serde(default)]
        stdout_truncated: bool,
        #[serde(default)]
        stderr_truncated: bool,
    },
    Error {
        #[serde(default)]
        error: String,
        #[serde(default)]
        error_code: String,
    },
    /// `started`, `heartbeat`, and what a PTY or the interactive shell sends.
    #[serde(other)]
    Other,
}
#[derive(Deserialize, Default)]
struct ErrorBody {
    error: Option<ErrorObject>,
}
#[derive(Deserialize)]
struct ErrorObject {
    message: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
}

pub struct SailModule {
    dialer: Arc<dyn WebSocketDialer>,
}
impl SailModule {
    pub fn new() -> std::io::Result<Self> {
        Ok(Self::with_dialer(Arc::new(TlsDialer::new()?)))
    }
    pub fn with_dialer(dialer: Arc<dyn WebSocketDialer>) -> Self {
        Self { dialer }
    }
}

/// Every key has a default.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    api_url: String,
    /// Where Sail finds an app by name: its apps endpoints are on another host.
    apps_url: String,
    /// The app the instance's Sailboxes belong to; `drydock-<instance>` when unset.
    app: Option<String>,
    /// Leave Sail's automatic sleep on. A sleeping Sailbox is reported stopped,
    /// and wakes on a command or a tunnel.
    auto_sleep: bool,
    /// How often drydockd lists Sailboxes.
    poll_seconds: u64,
    /// How long one create may take: Sail answers once the Sailbox is up, which
    /// "can take a few minutes".
    create_seconds: u64,
    /// How long one command may run: Sail answers an exec once it ends.
    exec_seconds: u64,
    /// How long one file upload may take.
    upload_seconds: u64,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            api_url: "https://sailbox-api.sailresearch.com/v1".into(),
            apps_url: "https://api.sailresearch.com/v1".into(),
            app: None,
            auto_sleep: false,
            poll_seconds: 30,
            create_seconds: 600,
            exec_seconds: 60,
            upload_seconds: 300,
        }
    }
}

#[async_trait]
impl Module for SailModule {
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
    fn smallest_size(&self) -> Size {
        Size { cpus: 1.0, memory_bytes: MEMORY_GIB.0 * GIB, disk_bytes: Some(DISK_GIB.0 * GIB) }
    }
    async fn configure(&self, name: &str, config: &ProviderConfiguration, http: Arc<dyn HttpClient>) -> Result<Arc<dyn Provider>> {
        let settings: Settings =
            serde_json::from_value(json!(config.settings)).map_err(|e| refused(format!("invalid Sail settings: {e}")))?;
        if [settings.poll_seconds, settings.create_seconds, settings.exec_seconds, settings.upload_seconds].contains(&0) {
            return Err(refused("Sail's poll, create, exec and upload settings must be positive"));
        }
        let app = settings.app.clone().unwrap_or_else(|| format!("drydock-{name}"));
        if app.trim().is_empty() {
            return Err(refused("Sail's app setting names an app: write app = \"…\", or leave it out"));
        }
        let api = Api::new(SAIL, &settings.api_url, Auth::Bearer, http.clone())?.classify(classify);
        let apps = Api::new(SAIL, &settings.apps_url, Auth::Bearer, http)?.classify(classify);
        Ok(Arc::new(Sail { name: name.to_owned(), ownership: config.ownership, app, settings, api, apps, dialer: self.dialer.clone() }))
    }
}

pub struct Sail {
    name: String,
    ownership: Ownership,
    /// The app every Sailbox this instance makes belongs to.
    app: String,
    settings: Settings,
    api: Api,
    apps: Api,
    dialer: Arc<dyn WebSocketDialer>,
}

/// Sail's errors carry a category beside the status:
/// https://docs.sailresearch.com/sailboxes-http-api.md#troubleshooting
fn classify(f: &Failure) -> ProtocolError {
    let error = serde_json::from_slice::<ErrorBody>(f.body).unwrap_or_default().error;
    let message = error.as_ref().and_then(|e| e.message.as_deref()).map_or_else(|| f.message(), |m| cut(m, EXPLANATION_CHARS));
    let explanation = match error.and_then(|e| e.kind) {
        Some(kind) => format!("{kind}: {message}"),
        None => message,
    };
    let reason = f.reason(&explanation);
    match f.status {
        // A create's conflict is the image: Sail's HTTP API boots a registry
        // image only once a Sail SDK has built that same image block.
        409 if f.operation.ends_with("/sailboxes") => ProtocolError::Refused {
            reason: format!("{reason} (Sail creates a Sailbox over HTTPS only from an image a Sail SDK has already built)"),
        },
        // The Sailbox cannot do this at all.
        501 => ProtocolError::Refused { reason },
        _ => f.standard(reason),
    }
}

/// The two architectures Sail builds and runs; a multi-arch image runs as
/// amd64 unless the create names one.
fn platforms() -> Vec<Platform> {
    vec![Platform::new("linux", "amd64"), Platform::new("linux", "arm64")]
}
/// Sail's word for a platform's architecture in an image block.
fn architecture(platform: &Platform) -> Result<&'static str> {
    match platform.architecture.as_str() {
        "amd64" => Ok("IMAGE_ARCHITECTURE_AMD64"),
        "arm64" => Ok("IMAGE_ARCHITECTURE_ARM64"),
        _ => Err(ProtocolError::ImageRefused {
            reason: "Sail runs only linux/amd64 and linux/arm64 Sailboxes".into(),
            refusal: ImageRefusal::UnsupportedPlatform { platform: platform.clone() },
        }),
    }
}

/// Sail takes limits, each rounded up to a power of two: whole vCPUs, and
/// memory and disk in GiB. A limit is not a reservation: Sail bills what the
/// Sailbox uses. https://docs.sailresearch.com/api-reference/lifecycle/create-a-sailbox.md
const CPUS: (u64, u64) = (1, 64);
const MEMORY_GIB: (u64, u64) = (16, 256);
const DISK_GIB: (u64, u64) = (8, 1024);

/// The size as Sail's create fields, when Sail takes it without rounding. A
/// size without disk leaves Sail's own default (256 GiB) in place.
fn limits(size: &Size) -> Result<Value> {
    let power = |n: u64, (lo, hi): (u64, u64)| (lo..=hi).contains(&n) && n.is_power_of_two();
    let gib = |bytes: u64| bytes.is_multiple_of(GIB).then_some(bytes / GIB);
    let cpus = (size.cpus.is_finite() && size.cpus.fract() == 0.0 && size.cpus >= 0.0).then_some(size.cpus as u64);
    let memory = gib(size.memory_bytes);
    let disk = size.disk_bytes.map(gib);
    match (cpus, memory, disk) {
        (Some(cpus), Some(memory), disk)
            if power(cpus, CPUS) && power(memory, MEMORY_GIB) && disk.is_none_or(|d| d.is_some_and(|d| power(d, DISK_GIB))) =>
        {
            let mut fields = json!({"vcpu_count": cpus, "memory_limit_gib": memory});
            if let Some(Some(disk)) = disk {
                fields["state_disk_limit_gib"] = json!(disk);
            }
            Ok(fields)
        }
        _ => Err(refused(format!(
            "Sail rounds each limit up to a power of two, so it takes only powers of two: {}..{} vCPUs, {}..{} GiB of memory, \
             and {}..{} GiB of disk or none (Sail's default)",
            CPUS.0, CPUS.1, MEMORY_GIB.0, MEMORY_GIB.1, DISK_GIB.0, DISK_GIB.1
        ))),
    }
}

/// The egress request as Sail's policy document; none for open egress. An
/// empty allowlist is Sail's no egress. Sail's entries name no port, and it
/// takes no IPv6: https://docs.sailresearch.com/reference/egress-policy.md#entries
fn policy(request: &EgressRequest) -> Result<Option<Value>> {
    let EgressRequest::DenyAll { direct } = request else { return Ok(None) };
    if direct.len() > ALLOWLIST_ENTRIES {
        return Err(refused(format!("a Sail allowlist holds at most {ALLOWLIST_ENTRIES} entries")));
    }
    let mut allowlist = Vec::new();
    for destination in direct {
        let entry = match destination {
            Destination::HostPort { .. } => {
                return Err(refused("Sail's egress entries name no port: an allowed destination is reachable on every port"));
            }
            Destination::Host { host } => host.as_str(),
            Destination::Cidr { cidr } => cidr.as_str(),
        };
        if ipv6(entry) {
            return Err(refused("Sail's egress takes no IPv6 entries: a Sailbox does not reach the internet over IPv6"));
        }
        allowlist.push(entry);
    }
    allowlist.sort_unstable();
    allowlist.dedup();
    Ok(Some(json!({"allowlist": allowlist})))
}
/// Whether the document Sail states a Sailbox runs under limits its egress:
/// no network, or an allowlist (empty is no egress).
fn limited(document: &Value) -> bool {
    document.get("no_network") == Some(&Value::Bool(true)) || document.get("allowlist").is_some_and(Value::is_array)
}

fn egress_model() -> EgressModel {
    const REFERENCE: &str = "https://docs.sailresearch.com/reference/egress-policy.md";
    use EgressShape::*;
    let api_host = HostAddress::try_from(API_HOST.to_owned()).expect("Sail's API host is a host name");
    EgressModel {
        shapes: vec![Open, DenyAll, AllowAddresses, AllowDomains],
        // Sail resolves an allowed name itself and closes a connection the
        // policy does not allow; the guest's /etc/hosts cannot redirect one.
        enforced: EnforcementSite::OutsideGuest,
        side_effects: vec![
            EgressSideEffect {
                shapes: vec![DenyAll, AllowAddresses, AllowDomains],
                opens: vec![Destination::Host { host: api_host }],
                note: "Sail's own API host stays reachable under every allowlist, the empty one included.".into(),
            },
            EgressSideEffect {
                shapes: vec![AllowDomains],
                opens: vec![],
                note: "A host name entry also allows connections that name no host to an address the Sailbox recently resolved \
                       it to, and other sites an allowed server serves, as a shared CDN does."
                    .into(),
            },
        ],
        mutable_while_running: true,
        sources: vec![
            format!("{REFERENCE}#entries"),
            format!("{REFERENCE}#what-an-entry-allows"),
            format!("{REFERENCE}#no-egress-and-no-network"),
            "https://docs.sailresearch.com/api-reference/egress-policies/set-a-sailboxs-egress-policy.md".into(),
        ],
    }
}

impl Sail {
    fn sailbox_url(&self, id: &str, rest: &[&str]) -> Result<reqwest::Url> {
        if id.is_empty() || id == "." || id == ".." {
            return Err(ProtocolError::not_found("not a Sail Sailbox id"));
        }
        self.api.url(&[&["sailboxes", id][..], rest].concat())
    }
    /// A lifecycle call that answers once Sail has recorded the change.
    fn change_url(&self, id: &str, change: &str) -> Result<reqwest::Url> {
        let mut url = self.sailbox_url(id, &[change])?;
        url.query_pairs_mut().append_pair("wait", "false");
        Ok(url)
    }
    /// A row as Sail gives it. The label is the row's `external_id`; the owner
    /// tag goes on, on a shared account, for a row in the instance's app.
    fn environment(&self, v: Sailbox) -> Result<Environment> {
        let mut state = kit::observe(STATES, &v.status);
        cause(&mut state, v.reason.as_deref(), v.initiated_by.as_deref());
        let ours = self.ownership == Ownership::SharedAccount && v.app_name.as_deref() == Some(self.app.as_str());
        let tags = ours.then(|| {
            let label = v.external_id.iter().map(|label| (LABEL_TAG.to_owned(), label.clone()));
            [(OWNER_TAG.to_owned(), self.name.clone())].into_iter().chain(label).collect()
        });
        let document = v.egress_policy.map(|p| p.document);
        Ok(Environment {
            id: v.sailbox_id.into(),
            label: v.external_id,
            provider: self.name.clone(),
            state,
            granted_size: kit::granted(SAIL, v.vcpu_count, v.memory_mib, MIB, v.state_disk_size_gib, GIB)?,
            // Sail's row states the policy the Sailbox runs under.
            egress: if document.as_ref().is_some_and(limited) { Enforcement::Enforced } else { Enforcement::Advisory },
            platform: v.architecture.filter(|a| ["amd64", "arm64"].contains(&a.as_str())).map(|a| Platform::new("linux", a)),
            egress_measured: false,
            egress_policy: document.map(|d| kit::digest(&d.to_string())),
            timestamp: v
                .status_changed_at
                .and_then(|t| DateTime::parse_from_rfc3339(&t).ok())
                .map(|t| t.with_timezone(&chrono::Utc).into()),
            vendor: Some(VendorState { state: v.status.into(), reason: v.error_message.or(v.reason), tags }),
            mounts: None,
        })
    }
}

/// Who stopped or ended a Sailbox, as Sail's `initiated_by` and `reason` say:
/// `user` is a call or a schedule of the key's organization, `system` is Sail
/// on its own (automatic sleep, a pause when credits run out, maintenance).
fn cause(state: &mut Observation, reason: Option<&str>, initiated_by: Option<&str>) {
    match state {
        Observation::Stopped { cause } => {
            *cause = match initiated_by {
                Some("user") => Some(StopCause::SuspendedByRequest),
                Some("system") => Some(StopCause::PausedByProvider),
                _ => None,
            }
        }
        Observation::Gone { cause } => {
            *cause = match (reason, initiated_by) {
                (Some("lifetime_expired"), _) => Some(GoneCause::LifetimeCapReached),
                (_, Some("user")) => Some(GoneCause::DestroyedByRequest),
                (_, Some("system")) => Some(GoneCause::DestroyedAtProvider),
                _ => None,
            }
        }
        _ => {}
    }
}

/// The label as Sail's `external_id`: at most 256 printable characters.
fn external_id(label: &str) -> Result<&str> {
    if label.chars().count() <= EXTERNAL_ID_CHARS && label.chars().all(|c| !c.is_control()) {
        return Ok(label);
    }
    Err(refused(format!("Sail keeps a label as a Sailbox's external_id, which holds at most {EXTERNAL_ID_CHARS} printable characters")))
}

#[async_trait]
impl Provider for Sail {
    fn capabilities(&self) -> Capabilities {
        let remote = kit::remote_sandbox(egress_model());
        Capabilities {
            suspend_resume: true,
            // Pause saves memory and comes back with processes intact, though
            // Sail says any Sailbox "can come back cold".
            suspend_preserves_memory: Some(true),
            bootstrap: BootstrapRoute::Upload,
            agent_tcp_port: NonZeroU16::new(AGENT_PORT),
            // A create with a label a live Sailbox in the app holds returns it.
            exclusive_label: true,
            platforms: platforms(),
            // Sail boots a registry image by digest, once a Sail SDK has built
            // it: its HTTP API builds nothing. A private image's login is
            // part of that build, so drydock sends none.
            image_routes: vec![ImageRoute::RegistryPull {
                auth: RegistryAuthKind::Anonymous,
                registration: CredentialRegistration::NotRequired,
                digest_references: true,
                tools_layer: ToolsLayer::Upload,
            }],
            // Pause, resume and terminate are sent to answer at once, and a
            // create of a held label returns the Sailbox as it is; a pause of
            // a paused Sailbox is Sail's to answer; list and terminate reach
            // the whole organization; and Sail resumes by id alone.
            semantics: Semantics { token_is_id: true, ..Semantics::default() },
            ..remote
        }
    }
    fn ways_in(&self) -> Vec<WayIn> {
        vec![WayIn::Poll { interval_ms: self.settings.poll_seconds.saturating_mul(1000) }]
    }
    fn operations(&self) -> Operations<'_> {
        Operations { exec: Some(self), files: Some(self), suspend_resume: Some(self), ..Operations::default() }
    }
    /// Nothing is made at Sail: its HTTP API builds no image, and a Sailbox
    /// boots the image by its digest.
    async fn prepare(&self, r: PrepareRequest, _: &Credentials) -> Result<Prepared> {
        let requested = prepare_platform(&r)?;
        let platform = platforms().into_iter().find(|p| *p == requested).unwrap_or_else(|| platforms().remove(0));
        let (_, platform) = check_prepare(SAIL, &r, &[ImageRouteKind::RegistryPull], &platform)?;
        if r.image_pull.is_some() {
            return Err(refused("Sail takes a private image's login only when a Sail SDK builds the image, which drydock does not"));
        }
        Ok(Prepared {
            provider: self.name.clone(),
            id: r.image_digest.clone(),
            platform,
            image_digest: r.image_digest,
            tools_digest: r.tools_digest,
        })
    }
    /// The instance's app, found or made, then one create in it, the label as
    /// the `external_id`. Sail answers once the Sailbox is up, or with the
    /// live Sailbox already holding the label, as it is.
    async fn provision(&self, r: ProvisionRequest, c: &Credentials) -> ProvisionResult {
        check_prepared(SAIL, &self.name, &r.prepared, &r.prepared.image_digest)?;
        let limits = limits(&r.size)?;
        let egress = policy(&r.egress)?;
        let label = external_id(&r.label)?;
        let find = Body::json(&json!({"name": self.app, "mint_if_missing": true}))?;
        let app: App = self.apps.call(Method::POST, self.apps.url(&["apps", "find"])?, find, c).await?;
        let mut body = json!({
            "name": label.chars().take(NAME_CHARS).collect::<String>(),
            "app_id": &*app.id,
            "external_id": label,
            "image": {"oci": {"ref": r.prepared.image_digest}, "architecture": architecture(&r.prepared.platform)?},
            "auto_sleep": {"automatic": self.settings.auto_sleep},
        });
        body.as_object_mut().expect("an object").extend(limits.as_object().expect("an object").clone());
        if let Some(egress) = egress {
            body["egress_policy"] = egress;
        }
        let deadline = Duration::from_secs(self.settings.create_seconds);
        let url = self.api.url(&["sailboxes"])?;
        let row: Sailbox =
            self.api.call_within(Method::POST, url, Body::json(&body)?, c, deadline).await.map_err(ProvisionFailure::creating)?;
        let created = row.created.unwrap_or(true);
        // The answer names neither the app nor the label: they are what was asked.
        let row = Sailbox { app_name: Some(self.app.clone()), external_id: Some(label.to_owned()), ..row };
        Ok(Provisioned::new(created, self.environment(row)?))
    }
    /// Every Sailbox in the organization that is not yet terminated, every
    /// page: drydockd applies ownership to the tags.
    async fn list(&self, c: &Credentials) -> Result<Vec<Environment>> {
        let mut rows = Vec::new();
        for page in 0..kit::api::MAX_PAGES {
            let mut url = self.api.url(&["sailboxes"])?;
            url.query_pairs_mut()
                .append_pair("limit", &PAGE.to_string())
                .append_pair("offset", &(page * PAGE).to_string())
                .append_pair("exclude_status", "terminated");
            let page: Page = self.api.get(url, c).await?;
            let more = page.has_more && !page.data.is_empty();
            for row in page.data {
                rows.push(self.environment(row)?);
            }
            if !more {
                return Ok(rows);
            }
        }
        Err(SAIL.bad_response())
    }
    async fn inspect(&self, id: &str, c: &Credentials) -> Result<Environment> {
        self.environment(self.api.get(self.sailbox_url(id, &[])?, c).await?)
    }
    async fn destroy(&self, id: &str, c: &Credentials) -> Result<()> {
        self.api.call::<Value>(Method::POST, self.change_url(id, "terminate")?, Body::None, c).await.map(drop)
    }
    async fn reach(&self, id: &str, _: &Credentials) -> Result<Reach> {
        Ok(Reach::relay(&self.name, id))
    }
    /// Sail's tunnel to the agent's TCP listener. Sail wakes a sleeping
    /// Sailbox for it, and answers a paused one 409.
    async fn relay(&self, id: &str, c: &Credentials) -> Result<ByteStream> {
        let mut url = self.sailbox_url(id, &["tunnel"])?;
        url.query_pairs_mut().append_pair("port", &AGENT_PORT.to_string());
        url.set_scheme("wss").map_err(|_| SAIL.bad_response())?;
        let token = Token::parse(self.agent_token(id, c).await?.expose()).map_err(|_| SAIL.bad_response())?;
        let headers = HeaderMap::from_iter([(http::header::AUTHORIZATION, self.api.key(c)?)]);
        let socket = self.dialer.dial(url.as_str(), headers).await.map_err(|error| match error {
            DialError::Refused { status, body } => {
                classify(&Failure { vendor: SAIL, operation: "tunnel", status, body: body.as_bytes(), retry_after: None })
            }
            DialError::Io(error) => ProtocolError::Unavailable {
                reason: "Sail tunnel transport failed".into(),
                retry_after: None,
                provider_error: Some(error.to_string()),
            },
        })?;
        let connected = tcp::connect(websocket::stream(socket, TUNNEL_FRAME), &token).await;
        connected.map(|stream| Box::new(stream) as ByteStream).map_err(|error| ProtocolError::Unavailable {
            reason: "the agent's TCP listener did not accept the tunnel".into(),
            retry_after: None,
            provider_error: Some(error.to_string()),
        })
    }
}

/// Pause and resume. Pause holds until resumed (a sleep would wake on any
/// command or tunnel), and Sail resumes by id alone, so the token is the id.
#[async_trait]
impl SuspendResume for Sail {
    async fn suspend(&self, id: &str, c: &Credentials) -> Result<ResumeToken> {
        self.api.call::<Value>(Method::POST, self.change_url(id, "pause")?, Body::None, c).await?;
        Ok(ResumeToken { token: Secret::new(id) })
    }
    /// Sail answers 200 whether or not the Sailbox can come back.
    async fn resume(&self, id: &str, _: ResumeToken, c: &Credentials) -> Result<()> {
        let resumed: Resumed = self.api.call(Method::POST, self.change_url(id, "resume")?, Body::None, c).await?;
        match &*resumed.resume_state {
            "terminal_unavailable" => Err(ProtocolError::Refused {
                reason: format!(
                    "Sail cannot resume Sailbox {id}: {}",
                    resumed.error_message.as_deref().map_or("it states no reason".into(), |m| cut(m, EXPLANATION_CHARS))
                ),
            }),
            _ => Ok(()),
        }
    }
}

impl Sail {
    /// One exec to its end: Sail streams newline-delimited events and ends
    /// with the exit.
    async fn command(&self, id: &str, argv: &[String], env: BTreeMap<&str, String>, user: &str, c: &Credentials) -> Result<GuestOutput> {
        let mut body = json!({"command": argv, "user": user, "timeout": self.settings.exec_seconds});
        if !env.is_empty() {
            body["env"] = json!(env);
        }
        let url = self.sailbox_url(id, &["exec"])?;
        let operation = operation(&Method::POST, &url);
        // The command's own timeout is Sail's; the request outlives it to hear the exit.
        let deadline = Duration::from_secs(self.settings.exec_seconds.saturating_add(30));
        let response = self.api.send_within(Method::POST, url, Body::json(&body)?, c, true, &[], Some(deadline)).await?;
        if !response.status().is_success() {
            return Err(self.api.failure(&operation, &response));
        }
        let mut output = GuestOutput::default();
        for line in response.body().split(|b| *b == b'\n').filter(|l| !l.trim_ascii().is_empty()) {
            let decode = |data: &str| STANDARD.decode(data).map_err(|_| SAIL.incomplete(&operation));
            match serde_json::from_slice::<Event>(line).map_err(|_| SAIL.incomplete(&operation))? {
                Event::Stdout { data } => output.chunks.push((false, decode(&data)?)),
                Event::Stderr { data } => output.chunks.push((true, decode(&data)?)),
                Event::Exit { status, return_code, timed_out, stdout_truncated, stderr_truncated } => {
                    output.timed_out = timed_out || status == "timed_out";
                    output.exit = return_code.map(|c| i32::try_from(c).unwrap_or(-1));
                    if stdout_truncated || stderr_truncated {
                        output.note = Some("Sail kept only part of the command's output".into());
                    }
                    return Ok(output);
                }
                Event::Error { error, error_code } => {
                    let reason = format!("Sail exec failed: {error_code}: {}", cut(&error, EXPLANATION_CHARS));
                    return Err(match error_code.as_str() {
                        "permission_denied" | "invalid_argument" | "failed_precondition" => ProtocolError::Refused { reason },
                        "not_found" => ProtocolError::not_found(reason),
                        _ => ProtocolError::unavailable(reason, None),
                    });
                }
                Event::Other => {}
            }
        }
        output.note = Some("Sail's exec stream ended before the command's exit".into());
        Ok(output)
    }
}

/// Sail's exec takes an argv, and a user in `uid:gid` form; the guest's
/// commands run as root.
#[async_trait]
impl Guest for Sail {
    fn vendor(&self) -> Vendor {
        SAIL
    }
    async fn run(&self, id: &str, script: &str, env: BTreeMap<&str, String>, c: &Credentials) -> Result<GuestOutput> {
        self.run_argv(id, &["sh".into(), "-c".into(), script.into()], env, c).await
    }
    async fn run_argv(&self, id: &str, argv: &[String], env: BTreeMap<&str, String>, c: &Credentials) -> Result<GuestOutput> {
        self.command(id, argv, env, ROOT, c).await
    }
}
/// A user's command, as the user it names or as root.
#[async_trait]
impl Exec for Sail {
    async fn exec(&self, id: &str, r: ExecRequest, c: &Credentials) -> Result<ByteStream> {
        let user = r.user.map_or_else(|| ROOT.to_owned(), String::from);
        Ok(self.command(id, &r.command, BTreeMap::new(), &user, c).await?.success(SAIL)?.into_stream())
    }
}

/// One write, as root; Sail makes the parents.
#[async_trait]
impl GuestFiles for Sail {
    async fn put(&self, id: &str, file: GuestFile, bytes: Bytes, c: &Credentials) -> Result<()> {
        let mut url = self.sailbox_url(id, &["files"])?;
        url.query_pairs_mut()
            .append_pair("path", &file.path)
            // Decimal permission bits: 0o755 goes as 493.
            .append_pair("mode", &file.mode.to_string())
            .append_pair("create_parents", "true")
            .append_pair("user", ROOT);
        let deadline = Duration::from_secs(self.settings.upload_seconds);
        let content = Body::Bytes(bytes, "application/octet-stream");
        self.api.call_within::<Value>(Method::PUT, url, content, c, deadline).await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size(cpus: f64, memory_gib: u64, disk_gib: Option<u64>) -> Size {
        Size { cpus, memory_bytes: memory_gib * GIB, disk_bytes: disk_gib.map(|d| d * GIB) }
    }

    // Sail rounds limits up to powers of two, so only sizes it takes as they
    // are pass; no disk leaves Sail's default.
    #[test]
    fn sizes_are_sails_powers_of_two() {
        assert_eq!(limits(&size(4.0, 16, None)).unwrap(), json!({"vcpu_count": 4, "memory_limit_gib": 16}));
        assert_eq!(limits(&size(1.0, 256, Some(1024))).unwrap()["state_disk_limit_gib"], json!(1024));
        for bad in [
            size(3.0, 16, None),
            size(4.0, 8, None),
            size(4.0, 24, None),
            size(128.0, 16, None),
            size(0.5, 16, None),
            size(4.0, 16, Some(4)),
            size(4.0, 16, Some(100)),
            Size { cpus: 4.0, memory_bytes: 16 * GIB + 1, disk_bytes: None },
        ] {
            assert!(limits(&bad).is_err(), "{bad:?}");
        }
    }

    // Deny-all is an allowlist; Sail cannot express ports or IPv6, so those
    // are refused rather than widened.
    #[test]
    fn egress_requests() {
        let host = |h: &str| Destination::Host { host: HostAddress::try_from(h.to_owned()).unwrap() };
        assert_eq!(policy(&EgressRequest::Open).unwrap(), None);
        assert_eq!(policy(&EgressRequest::DenyAll { direct: vec![] }).unwrap(), Some(json!({"allowlist": []})));
        let direct = vec![host("pypi.org"), host("github.com")];
        assert_eq!(policy(&EgressRequest::DenyAll { direct }).unwrap(), Some(json!({"allowlist": ["github.com", "pypi.org"]})));
        let port = Destination::HostPort { host: HostAddress::try_from("github.com".to_owned()).unwrap(), port: Port::new(443).unwrap() };
        assert!(policy(&EgressRequest::DenyAll { direct: vec![port] }).is_err());
        let v6 = Destination::Cidr { cidr: Cidr::try_from("2001:db8::/32".to_owned()).unwrap() };
        assert!(policy(&EgressRequest::DenyAll { direct: vec![v6] }).is_err());
        assert!(limited(&json!({"allowlist": []})) && limited(&json!({"no_network": true})));
        assert!(!limited(&json!({})) && !limited(&json!({"blocked": ["x.com"]})));
    }

    // A label Sail's external_id cannot hold is refused, never cut.
    #[test]
    fn labels_are_external_ids() {
        assert_eq!(external_id("crew/vessel 1").unwrap(), "crew/vessel 1");
        assert!(external_id(&"x".repeat(EXTERNAL_ID_CHARS + 1)).is_err());
        assert!(external_id("a\nb").is_err());
    }
}
