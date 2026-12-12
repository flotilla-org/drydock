//! A stand-in Archil, in process: its control plane checks every request
//! against what Archil's reference requires (the key, each create field's
//! range and form, which states each lifecycle call takes), and its process
//! endpoint checks the subprotocols, the frames and both credit windows as
//! Archil's SDKs keep them. One test per behaviour.
use super::{wire::*, *};
use drydock_transport::{
    Listener,
    websocket::{
        tokio_tungstenite,
        tungstenite::{
            Message,
            handshake::server::{ErrorResponse, Request, Response},
        },
    },
};
use futures::{SinkExt, StreamExt};
use prost::Message as _;
use rigging_http_client::ChannelLabel;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const KEY: &str = "key-test";
const TOKEN: &str = "tok-1";

fn platform() -> Platform {
    Platform::new("linux", "amd64")
}
fn credentials() -> Credentials {
    Credentials::new(Some(Secret::new(KEY)))
}
fn host(h: &str) -> Destination {
    Destination::Host { host: HostAddress::try_from(h.to_owned()).unwrap() }
}
fn cidr(c: &str) -> Destination {
    Destination::Cidr { cidr: Cidr::try_from(c.to_owned()).unwrap() }
}
fn size(cpus: f64, memory_mib: u64) -> Size {
    Size { cpus, memory_bytes: memory_mib * MIB, disk_bytes: None }
}

/// Archil's state, as the stand-in holds it.
#[derive(Default)]
struct State {
    sandboxes: BTreeMap<String, Value>,
    /// Each sandbox's network policy as `GET …/network` states it.
    networks: BTreeMap<String, Value>,
    /// Every request, as `METHOD path?query`.
    asked: Vec<String>,
    created: Vec<Value>,
    /// A list answer's top-level cursor, for the next list.
    cursor: Option<&'static str>,
    /// Refuse every policy read, as Archil's reference does not say it does.
    refuse_network: bool,
}
#[derive(Default)]
struct ControlPlane {
    state: Mutex<State>,
}
fn error(status: u16, code: &str, message: &str) -> (u16, Value) {
    (status, json!({"success": false, "error": message, "code": code}))
}
fn ok(status: u16, data: Value) -> (u16, Value) {
    (status, json!({"success": true, "data": data}))
}
/// A label key or value as Archil's reference allows one.
fn label_fits(s: &str) -> bool {
    (1..=63).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
/// What Archil's create reference requires of a body, or why it refuses.
fn check_create(body: &Value) -> std::result::Result<(), String> {
    const KNOWN: &[&str] = &[
        "name",
        "vcpu_count",
        "mem_size_mib",
        "base_image",
        "image_id",
        "labels",
        "network",
        "idle_ttl_seconds",
        "max_ttl_seconds",
        "on_timeout",
        "env",
        "mounts",
    ];
    let body = body.as_object().ok_or("body is not an object")?;
    if let Some(key) = body.keys().find(|k| !KNOWN.contains(&k.as_str())) {
        return Err(format!("unknown field {key}"));
    }
    let within = |key: &str, lo: u64, hi: u64| body.get(key).is_none_or(|v| v.as_u64().is_some_and(|n| (lo..=hi).contains(&n)));
    if !within("vcpu_count", 1, 32) || !within("mem_size_mib", 256, 65536) || !within("idle_ttl_seconds", 0, 86400) {
        return Err("a size or timeout is out of range".into());
    }
    if body.contains_key("base_image") == body.contains_key("image_id") {
        return Err("exactly one of base_image and image_id".into());
    }
    if let Some(labels) = body.get("labels") {
        let labels = labels.as_object().ok_or("labels is not an object")?;
        let fits = labels.len() <= 32
            && labels.iter().all(|(k, v)| label_fits(k) && !k.starts_with("archil.") && v.as_str().is_some_and(label_fits));
        if !fits {
            return Err("a label is malformed".into());
        }
    }
    if let Some(egress) = body.get("network").map(|n| &n["egress"]) {
        let default = egress["default"].as_str();
        let rules =
            ["allow", "deny"].iter().all(|k| egress.get(*k).is_none_or(|r| r.as_array().is_some_and(|r| r.iter().all(Value::is_string))));
        if !matches!(default, Some("allow" | "deny")) || !rules {
            return Err("network.egress is malformed".into());
        }
    }
    Ok(())
}
impl ControlPlane {
    fn put(&self, id: &str, status: &str, labels: Value) {
        let row = json!({"sandbox_id": id, "status": status, "labels": labels, "vcpu_count": 2, "mem_size_mib": 1024,
            "platform": "amd64", "created_at": "2026-12-11T10:00:00Z", "running_at": "2026-12-11T10:00:05Z"});
        let mut state = self.state.lock().unwrap();
        state.sandboxes.insert(id.into(), row);
        state.networks.insert(id.into(), json!({}));
    }
    /// Archil moving a sandbox on by itself, `exit_reason` as it writes it.
    fn moved(&self, id: &str, status: &str, exit_reason: Option<&str>) {
        let mut state = self.state.lock().unwrap();
        let row = state.sandboxes.get_mut(id).unwrap();
        row["status"] = json!(status);
        if let Some(reason) = exit_reason {
            row["exit_reason"] = json!(reason);
            row["finished_at"] = json!("2026-12-12T10:00:05Z");
        }
    }
    fn status(&self, id: &str) -> Option<String> {
        self.state.lock().unwrap().sandboxes.get(id).map(|r| r["status"].as_str().unwrap().to_owned())
    }
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.state.lock().unwrap().asked)
    }
    fn answer(&self, request: &reqwest::Request) -> (u16, Value) {
        let mut state = self.state.lock().unwrap();
        let url = request.url();
        let query = url.query().map(|q| format!("?{q}")).unwrap_or_default();
        state.asked.push(format!("{} {}{query}", request.method(), url.path()));
        let segments: Vec<&str> = url.path().trim_start_matches('/').split('/').collect();
        let body = request.body().and_then(|b| b.as_bytes()).map(|b| serde_json::from_slice::<Value>(b).unwrap());
        let status = |state: &State, id: &str| state.sandboxes.get(id).map(|r| r["status"].as_str().unwrap().to_owned());
        match (request.method().as_str(), &segments[..]) {
            ("POST", ["api", "sandboxes"]) => {
                let body = body.unwrap_or_default();
                if let Err(reason) = check_create(&body) {
                    return error(400, "invalid_request", &reason);
                }
                let id = format!("0b5e6f1c-0000-4000-8000-00000000000{}", state.created.len() + 1);
                let row = json!({"sandbox_id": id, "status": "pending", "labels": body["labels"],
                    "vcpu_count": body["vcpu_count"], "mem_size_mib": body["mem_size_mib"], "base_image": body["base_image"],
                    "platform": "amd64", "created_at": "2026-12-11T10:00:00Z", "idle_ttl_seconds": body["idle_ttl_seconds"]});
                state.networks.insert(id.clone(), body.get("network").cloned().unwrap_or(json!({})));
                state.sandboxes.insert(id, row.clone());
                state.created.push(body);
                ok(202, row)
            }
            ("GET", ["api", "sandboxes"]) => {
                let wanted: Vec<(String, String)> = url
                    .query_pairs()
                    .filter(|(k, _)| k == "label")
                    .map(|(_, v)| v.split_once('=').map(|(k, v)| (k.to_owned(), v.to_owned())).unwrap())
                    .collect();
                let rows: Vec<&Value> =
                    state.sandboxes.values().filter(|r| wanted.iter().all(|(k, v)| r["labels"][k].as_str() == Some(v.as_str()))).collect();
                let mut answer = json!({"success": true, "data": {"sandboxes": rows}});
                if let Some(cursor) = state.cursor {
                    answer["nextCursor"] = json!(cursor);
                }
                (200, answer)
            }
            (method, ["api", "sandboxes", id, rest @ ..]) => {
                let id = id.to_string();
                let Some(current) = status(&state, &id) else { return error(404, "sandbox_not_found", "Sandbox not found") };
                let set = |state: &mut State, to: &str| {
                    state.sandboxes.get_mut(&id).unwrap()["status"] = json!(to);
                    state.sandboxes[&id].clone()
                };
                match (method, rest, current.as_str()) {
                    ("GET", [], _) => ok(200, state.sandboxes[&id].clone()),
                    ("GET", ["network"], _) if state.refuse_network => error(409, "conflict", "no policy to state"),
                    ("GET", ["network"], _) => ok(200, state.networks[&id].clone()),
                    ("DELETE", [], "stopped" | "exited" | "failed") => {
                        state.sandboxes.remove(&id);
                        (204, Value::Null)
                    }
                    ("DELETE", [], _) => error(409, "sandbox_not_stopped", "The sandbox must be stopped, exited, or failed"),
                    ("POST", ["stop"], "pausing") => error(409, "sandbox_pause_in_progress", "A pause is in progress"),
                    ("POST", ["stop"], "stopped" | "exited" | "failed") => ok(200, state.sandboxes[&id].clone()),
                    ("POST", ["stop"], _) => ok(202, set(&mut state, "stopping")),
                    ("POST", ["pause"], "running") => ok(202, set(&mut state, "pausing")),
                    ("POST", ["pause"], "paused") => ok(200, state.sandboxes[&id].clone()),
                    ("POST", ["pause"], _) => error(409, "sandbox_not_running", "Only a running sandbox can be paused"),
                    ("POST", ["resume"], "paused") => ok(202, set(&mut state, "pending")),
                    ("POST", ["resume"], "running") => ok(200, state.sandboxes[&id].clone()),
                    ("POST", ["resume"], _) => error(409, "sandbox_not_paused", "Only a paused sandbox can be resumed"),
                    ("POST", ["connections"], "running") => ok(
                        200,
                        json!({"url": "wss://proc.archil.test/v2?ignored", "endpoint": "wss://proc.archil.test/v2",
                            "token": TOKEN, "expires_at": "2026-12-11T11:00:00Z"}),
                    ),
                    ("POST", ["connections"], _) => error(409, "sandbox_not_running", "The sandbox is not running"),
                    _ => error(404, "not_found", "no such route"),
                }
            }
            _ => error(404, "not_found", "no such route"),
        }
    }
}
#[async_trait]
impl HttpClient for ControlPlane {
    async fn execute(&self, request: reqwest::Request, _: &ChannelLabel) -> std::result::Result<http::Response<Bytes>, String> {
        let authorized = request.headers().get(header::AUTHORIZATION).is_some_and(|v| v == &format!("Bearer {KEY}")[..]);
        let (status, body) = if authorized { self.answer(&request) } else { (401, json!("Unauthorized")) };
        let body = match body {
            Value::Null => Bytes::new(),
            Value::String(text) => Bytes::from(text),
            body => Bytes::from(body.to_string()),
        };
        Ok(http::Response::builder().status(status).body(body).unwrap())
    }
}

/// What the stand-in's process does once its stdin closes, given the start.
type Run = fn(&Start, &[u8]) -> Vec<Server>;

/// Archil's process endpoint: one process per connection, every client frame
/// checked. It answers `started`, keeps stdin within the credit it granted
/// (returning it as it reads), and sends output only within the client's.
/// Each connection's start and stdin chunk sizes are kept.
#[derive(Default)]
struct Endpoint {
    starts: Mutex<Vec<Start>>,
    chunks: Mutex<Vec<usize>>,
}
impl Endpoint {
    fn serve(self: &Arc<Self>, run: Run) -> Arc<dyn WebSocketDialer> {
        let (dialer, mut listener) = drydock_transport::memory();
        let endpoint = self.clone();
        tokio::spawn(async move {
            while let Ok(stream) = listener.accept().await {
                let endpoint = endpoint.clone();
                tokio::spawn(async move { endpoint.process(stream, run).await });
            }
        });
        Arc::new(dialer)
    }
    async fn process(&self, stream: drydock_transport::ByteStream, run: Run) {
        // tungstenite's callback type, which this test does not choose.
        #[allow(clippy::result_large_err)]
        let check = |request: &Request, mut response: Response| -> std::result::Result<Response, ErrorResponse> {
            let offered = request.headers().get(header::SEC_WEBSOCKET_PROTOCOL).and_then(|v| v.to_str().ok()).unwrap_or_default();
            let offered: Vec<&str> = offered.split(',').map(str::trim).collect();
            let token = format!("{TOKEN_PREFIX}{TOKEN}");
            if request.uri() != "wss://proc.archil.test/v2" && request.uri().path() != "/v2"
                || !offered.contains(&PROTOCOL)
                || !offered.contains(&token.as_str())
            {
                return Err(http::Response::builder().status(401).body(Some("bad connection".into())).unwrap());
            }
            response.headers_mut().insert(header::SEC_WEBSOCKET_PROTOCOL, PROTOCOL.parse().unwrap());
            Ok(response)
        };
        let mut socket = tokio_tungstenite::accept_hdr_async(stream, check).await.unwrap();
        let next = |message: Message| match message {
            Message::Binary(bytes) => {
                let frame = ClientFrame::decode(bytes).expect("a client frame Archil can read");
                assert_eq!(frame.channel_id, 1);
                Some(frame.body.expect("a frame with a body"))
            }
            _ => None,
        };
        let send = |body: Server| Message::binary(ServerFrame { channel_id: 1, body: Some(body) }.encode_to_vec());
        let Some(Client::Start(start)) = next(socket.next().await.unwrap().unwrap()) else { panic!("the first frame is not a start") };
        self.starts.lock().unwrap().push(start.clone());
        socket.send(send(Server::Started(ProcessIdentity { process_id: "p1".into() }))).await.unwrap();
        let echo = start.command.ends_with("--bridge");
        let (mut stdin_credit, mut output_credit, mut read) = (INITIAL_WINDOW, INITIAL_WINDOW, 0u64);
        let mut stdin = Vec::new();
        let mut pending: std::collections::VecDeque<Server> = Default::default();
        let mut closed = false;
        loop {
            // Output goes out only within the client's credit.
            while let Some(Server::Stdout(o) | Server::Stderr(o)) = pending.front() {
                if output_credit < cost(o.data.len()) {
                    break;
                }
                output_credit -= cost(o.data.len());
                socket.send(send(pending.pop_front().unwrap())).await.unwrap();
            }
            if closed && pending.front().is_some_and(|b| !matches!(b, Server::Stdout(_) | Server::Stderr(_))) {
                for body in pending.drain(..) {
                    socket.send(send(body)).await.unwrap();
                }
                return;
            }
            let Some(Ok(message)) = socket.next().await else { return };
            match next(message) {
                Some(Client::WindowUpdate(w)) => output_credit += u64::from(w.bytes),
                Some(Client::Stdin(data)) => {
                    assert!(data.len() <= MAX_DATA, "a stdin frame over {MAX_DATA} bytes");
                    assert!(stdin_credit >= cost(data.len()), "stdin past the credit Archil granted");
                    self.chunks.lock().unwrap().push(data.len());
                    stdin_credit -= cost(data.len());
                    read += cost(data.len());
                    if read >= INITIAL_WINDOW / 2 {
                        stdin_credit += read;
                        socket
                            .send(Message::binary(
                                ServerFrame { channel_id: 1, body: Some(Server::WindowUpdate(WindowUpdate { bytes: read as u32 })) }
                                    .encode_to_vec(),
                            ))
                            .await
                            .unwrap();
                        read = 0;
                    }
                    if echo && data == b"noisy" {
                        // More stderr than the whole 8 MiB window, then a word on stdout.
                        pending.extend((0..200).map(|_| Server::Stderr(Output { offset: 0, data: vec![b'e'; MAX_DATA] })));
                        pending.push_back(stdout(b"done"));
                    } else if echo {
                        pending.push_back(Server::Stdout(Output { offset: 0, data: data.clone() }));
                    }
                    stdin.extend(data);
                }
                Some(Client::CloseStdin(_)) => {
                    closed = true;
                    pending.extend(run(&start, &stdin));
                }
                Some(Client::Start(_)) => panic!("a second start on one connection"),
                None => {}
            }
        }
    }
}
fn exit(code: i32) -> Server {
    Server::Exit(Exit { status: COMPLETED, exit_code: Some(code), exit_reason: None, cursor: 0, oom_killed: false })
}
fn stdout(text: &[u8]) -> Server {
    Server::Stdout(Output { offset: 0, data: text.to_vec() })
}

async fn configure(
    settings: Value,
    ownership: Ownership,
    archil: Arc<ControlPlane>,
    dialer: Arc<dyn WebSocketDialer>,
) -> Result<Arc<dyn Provider>> {
    let config = ProviderConfiguration {
        module: "archil".into(),
        settings: serde_json::from_value(settings).unwrap(),
        ownership,
        ..Default::default()
    };
    ArchilModule::with_dialer(dialer).configure("lab", &config, archil).await
}
async fn provider(archil: &Arc<ControlPlane>) -> Arc<dyn Provider> {
    let (dialer, _) = drydock_transport::memory();
    configure(json!({}), Ownership::SharedAccount, archil.clone(), Arc::new(dialer)).await.unwrap()
}
/// A provider whose process connections reach `endpoint` running `run`, with
/// a running sandbox `sb`.
async fn guest(run: Run) -> (Arc<Archil>, Arc<Endpoint>) {
    let control = Arc::new(ControlPlane::default());
    control.put("sb", "running", json!({}));
    let endpoint = Arc::new(Endpoint::default());
    (module(control, endpoint.serve(run)), endpoint)
}
/// The module's provider itself, for its Guest port, which a configured
/// `dyn Provider` does not show.
fn module(control: Arc<ControlPlane>, dialer: Arc<dyn WebSocketDialer>) -> Arc<Archil> {
    let settings = Settings { exec_seconds: 5, ..Settings::default() };
    let api = Api::new(ARCHIL, &settings.api_url, Auth::Bearer, control).unwrap().classify(classify);
    Arc::new(Archil { name: "lab".into(), ownership: Ownership::SharedAccount, settings, api, dialer })
}
fn prepared(digest: &str) -> Prepared {
    Prepared { provider: "lab".into(), id: digest.into(), platform: platform(), image_digest: digest.into(), tools_digest: "tools".into() }
}
fn provision_request(label: &str, egress: EgressRequest) -> ProvisionRequest {
    let digest = format!("ghcr.io/acme/tool@sha256:{}", "a".repeat(64));
    ProvisionRequest {
        label: label.into(),
        prepared: prepared(&digest),
        size: size(2.0, 1024),
        egress,
        ssh_public_key: None,
        mounts: vec![],
    }
}

// Every setting has a default; zeroes, unknown keys and, on a shared
// account, an instance name no label value holds are refused.
#[tokio::test]
async fn settings() {
    let (dialer, _) = drydock_transport::memory();
    let dialer: Arc<dyn WebSocketDialer> = Arc::new(dialer);
    let archil = Arc::new(ControlPlane::default());
    assert!(configure(json!({}), Ownership::SharedAccount, archil.clone(), dialer.clone()).await.is_ok());
    for bad in [json!({"poll_seconds": 0}), json!({"exec_seconds": 0}), json!({"upload_seconds": 0}), json!({"region": "eu"})] {
        let result = configure(bad.clone(), Ownership::SharedAccount, archil.clone(), dialer.clone()).await;
        assert!(matches!(result, Err(ProtocolError::Refused { .. })), "{bad}");
    }
    let config = ProviderConfiguration { module: "archil".into(), ..Default::default() };
    let module = ArchilModule::with_dialer(dialer.clone());
    assert!(module.configure("lab one", &config, archil.clone()).await.is_err());
    let owned = ProviderConfiguration { ownership: Ownership::OwnedAccount, ..config };
    assert!(module.configure("lab one", &owned, archil).await.is_ok());
}

// Prepare makes nothing at Archil: the prepared form is the image digest.
// A registry login is refused, as Archil takes it only through its images API.
#[tokio::test]
async fn prepare_names_the_digest_and_calls_nothing() {
    let archil = Arc::new(ControlPlane::default());
    let provider = provider(&archil).await;
    let digest = format!("ghcr.io/acme/tool@sha256:{}", "a".repeat(64));
    let request = |image_pull| PrepareRequest {
        size: size(1.0, 256),
        platform: Some(platform()),
        route: Some(ImageRouteKind::RegistryPull),
        image_pull,
        image_digest: digest.clone(),
        tools_digest: format!("ghcr.io/acme/tools@sha256:{}", "b".repeat(64)),
    };
    let prepared = provider.prepare(request(None), &credentials()).await.unwrap();
    assert_eq!((prepared.id.as_str(), prepared.image_digest.as_str()), (digest.as_str(), digest.as_str()));
    let login = RegistryCredential { username: "u".into(), secret: Secret::new("p") };
    assert!(matches!(provider.prepare(request(Some(login)), &credentials()).await, Err(ProtocolError::Refused { .. })));
    assert!(archil.asked().is_empty());
}

// Provision is one create: the image by digest, the size, the label
// (encoded into Archil's label characters) and the owner tag as labels, the
// idle pause off. Its answer is the pending row, with the policy Archil
// then states it holds, read back as inspect reads it; the label reads back
// as it was given.
#[tokio::test]
async fn provision_creates_then_reads_the_policy_back() {
    let archil = Arc::new(ControlPlane::default());
    let provider = provider(&archil).await;
    let created = provider.provision(provision_request("check/archil #1", EgressRequest::Open), &credentials()).await.unwrap();
    let Provisioned::Created(environment) = created else { panic!("not created") };
    assert_eq!(environment.label.as_deref(), Some("check/archil #1"));
    assert_eq!(environment.state, kit::starting());
    assert_eq!(environment.granted_size, Some(size(2.0, 1024)));
    assert_eq!(environment.egress, Enforcement::Advisory);
    assert!(environment.egress_policy.is_some());
    let body = archil.state.lock().unwrap().created[0].clone();
    assert_eq!(
        body,
        json!({"base_image": format!("ghcr.io/acme/tool@sha256:{}", "a".repeat(64)), "vcpu_count": 2, "mem_size_mib": 1024,
            "labels": {"flotilla.label": "check_2farchil_20_231", "drydock.provider": "lab"}, "idle_ttl_seconds": 0})
    );
    let id = &environment.id;
    assert_eq!(archil.asked(), ["POST /api/sandboxes".to_owned(), format!("GET /api/sandboxes/{id}/network")]);
    // Archil's 63 characters count the encoded label: a longer one is refused, not cut.
    assert!(matches!(
        provider.provision(provision_request(&"/".repeat(22), EgressRequest::Open), &credentials()).await,
        Err(ProvisionFailure { .. })
    ));
    assert!(archil.asked().is_empty());
}

// Archil sizes in whole vCPUs and MiB in its ranges, and takes no disk size.
#[test]
fn sizes() {
    assert_eq!(shape(&size(1.0, 256)).unwrap(), json!({"vcpu_count": 1, "mem_size_mib": 256}));
    assert_eq!(shape(&size(32.0, 65536)).unwrap(), json!({"vcpu_count": 32, "mem_size_mib": 65536}));
    for bad in [
        size(0.5, 1024),
        size(33.0, 1024),
        size(0.0, 1024),
        size(2.0, 255),
        size(2.0, 65537),
        Size { cpus: 2.0, memory_bytes: 1024 * MIB + 1, disk_bytes: None },
        Size { cpus: 2.0, memory_bytes: 1024 * MIB, disk_bytes: Some(10 << 30) },
    ] {
        assert!(shape(&bad).is_err(), "{bad:?}");
    }
}

// Deny-all is Archil's deny default with an allow entry per destination; a
// port or IPv6 is refused, not widened. Archil takes the policy at create,
// and the provision's answer is enforced.
#[tokio::test]
async fn egress_policy() {
    assert_eq!(policy(&EgressRequest::Open).unwrap(), None);
    let direct = vec![host("pypi.org"), cidr("140.82.112.4/32"), cidr("10.0.0.0/8"), host("pypi.org")];
    let expected = json!({"egress": {"default": "deny", "allow": ["10.0.0.0/8", "140.82.112.4", "pypi.org"]}});
    assert_eq!(policy(&EgressRequest::DenyAll { direct: direct.clone() }).unwrap(), Some(expected.clone()));
    let port = Destination::HostPort { host: HostAddress::try_from("pypi.org".to_owned()).unwrap(), port: Port::new(443).unwrap() };
    for bad in [port, cidr("2001:db8::/32")] {
        assert!(matches!(policy(&EgressRequest::DenyAll { direct: vec![bad] }), Err(ProtocolError::Refused { .. })));
    }
    let archil = Arc::new(ControlPlane::default());
    let provider = provider(&archil).await;
    let created = provider.provision(provision_request("crew-1", EgressRequest::DenyAll { direct }), &credentials()).await.unwrap();
    assert_eq!(archil.state.lock().unwrap().created[0]["network"], expected);
    // The answer states the policy Archil then holds: a deny default, enforced.
    assert_eq!(created.into_inner().egress, Enforcement::Enforced);
}

// Inspect reads the policy Archil states: a deny default is enforced, open
// and Archil's managed free-plan allowlist are not. A pause Archil made is
// stopped, with no cause drydock reads, and Archil's own words beside it.
#[tokio::test]
async fn inspect_states_the_policy_and_archils_words() {
    let archil = Arc::new(ControlPlane::default());
    let provider = provider(&archil).await;
    for (id, network, enforced) in [
        ("a", json!({"egress": {"default": "deny", "allow": ["pypi.org"]}}), true),
        ("b", json!({}), false),
        ("c", json!({"egress": {"default": "deny", "allow": ["pypi.org"]}, "managed": true}), false),
    ] {
        archil.put(id, "running", json!({"flotilla.label": id}));
        archil.state.lock().unwrap().networks.insert(id.into(), network);
        let environment = provider.inspect(id, &credentials()).await.unwrap();
        assert_eq!(environment.egress == Enforcement::Enforced, enforced, "{id}");
        assert!(environment.egress_policy.is_some());
    }
    let words = "session reached its 24 hour limit";
    archil.moved("a", "paused", Some(words));
    let environment = provider.inspect("a", &credentials()).await.unwrap();
    assert_eq!(environment.state, Observation::Stopped { cause: None, kept: None });
    let vendor = environment.vendor.unwrap();
    assert_eq!((vendor.state.as_str(), vendor.reason.as_deref()), ("paused", Some(words)));
    assert_eq!(environment.label.as_deref(), Some("a"));
    archil.moved("b", "exited", Some("guest exited with code 0"));
    assert_eq!(provider.inspect("b", &credentials()).await.unwrap().state, kit::stopped(StopCause::GuestHalted));
    assert!(matches!(provider.inspect("gone", &credentials()).await, Err(ProtocolError::NotFound { .. })));
    // Were Archil to refuse the policy of a sandbox not running, its egress is not stated.
    archil.state.lock().unwrap().refuse_network = true;
    let paused = provider.inspect("a", &credentials()).await.unwrap();
    assert_eq!((paused.egress, paused.egress_policy), (Enforcement::Advisory, None));
    archil.moved("a", "running", None);
    assert!(matches!(provider.inspect("a", &credentials()).await, Err(ProtocolError::Refused { .. })));
}

// On a shared account Archil filters the list to the owner label; on an owned
// one it lists everything. Rows carry the label decoded. A cursor in the answer means a short list.
#[tokio::test]
async fn list_filters_by_the_owner_label() {
    let archil = Arc::new(ControlPlane::default());
    archil.put("mine", "running", json!({"flotilla.label": "crew_2f1", "drydock.provider": "lab"}));
    archil.put("unwritten", "running", json!({"flotilla.label": "crew_1", "drydock.provider": "lab"}));
    archil.put("theirs", "running", json!({"app": "web"}));
    let shared = provider(&archil).await;
    let listed = shared.list(&credentials()).await.unwrap();
    // The label decoded; one drydock did not write has none.
    assert_eq!(
        listed.iter().map(|e| (e.id.as_str(), e.label.as_deref())).collect::<Vec<_>>(),
        [("mine", Some("crew/1")), ("unwritten", None)]
    );
    assert_eq!(archil.asked(), ["GET /api/sandboxes?label=drydock.provider%3Dlab"]);
    let (dialer, _) = drydock_transport::memory();
    let owned = configure(json!({}), Ownership::OwnedAccount, archil.clone(), Arc::new(dialer)).await.unwrap();
    assert_eq!(owned.list(&credentials()).await.unwrap().len(), 3);
    assert_eq!(archil.asked(), ["GET /api/sandboxes"]);
    archil.state.lock().unwrap().cursor = Some("c2");
    assert!(matches!(shared.list(&credentials()).await, Err(ProtocolError::Internal { .. })));
}

// Archil deletes only a stopped sandbox: a live one is asked to stop and the
// answer is unavailable; one stopping is not asked again; a stopped one goes.
#[tokio::test]
async fn destroy_stops_first() {
    let archil = Arc::new(ControlPlane::default());
    let provider = provider(&archil).await;
    assert!(provider.capabilities().destroys_stopped_only);
    archil.put("sb", "running", json!({}));
    let unavailable = |r: Result<()>| matches!(r, Err(ProtocolError::Unavailable { retry_after: Some(2), .. }));
    assert!(unavailable(provider.destroy("sb", &credentials()).await));
    assert_eq!(archil.asked(), ["GET /api/sandboxes/sb", "POST /api/sandboxes/sb/stop"]);
    assert!(unavailable(provider.destroy("sb", &credentials()).await));
    assert_eq!(archil.asked(), ["GET /api/sandboxes/sb"]);
    archil.moved("sb", "pausing", None);
    assert!(unavailable(provider.destroy("sb", &credentials()).await));
    assert_eq!(archil.asked(), ["GET /api/sandboxes/sb"]);
    archil.moved("sb", "deleting", None);
    provider.destroy("sb", &credentials()).await.unwrap();
    assert_eq!(archil.asked(), ["GET /api/sandboxes/sb"]);
    archil.moved("sb", "stopped", None);
    provider.destroy("sb", &credentials()).await.unwrap();
    assert_eq!(archil.asked(), ["GET /api/sandboxes/sb", "DELETE /api/sandboxes/sb"]);
    assert_eq!(archil.status("sb"), None);
    assert!(matches!(provider.destroy("sb", &credentials()).await, Err(ProtocolError::NotFound { .. })));
}

// Suspend is Archil's pause, whose token is the id; resume is its resume.
// Archil's refusal of a pause or resume in the wrong state is its own.
#[tokio::test]
async fn suspend_and_resume() {
    let archil = Arc::new(ControlPlane::default());
    let provider = provider(&archil).await;
    archil.put("sb", "running", json!({}));
    let ports = provider.operations().suspend_resume.unwrap();
    let token = ports.suspend("sb", &credentials()).await.unwrap();
    assert_eq!(token.token.expose(), "sb");
    assert_eq!(archil.status("sb").as_deref(), Some("pausing"));
    assert!(matches!(ports.resume("sb", token.clone(), &credentials()).await, Err(ProtocolError::Refused { .. })));
    archil.moved("sb", "paused", None);
    ports.resume("sb", token, &credentials()).await.unwrap();
    assert_eq!(archil.status("sb").as_deref(), Some("pending"));
    let capabilities = provider.capabilities();
    assert!(capabilities.suspend_resume && capabilities.semantics.token_is_id);
    assert_eq!(capabilities.suspend_preserves_memory, Some(true));
}

// Archil's error body and statuses as drydock's errors.
#[test]
fn errors() {
    let failure =
        |status, body: &'static [u8]| Failure { vendor: ARCHIL, operation: "POST /api/sandboxes", status, body, retry_after: None };
    match classify(&failure(409, br#"{"success":false,"error":"Image is not ready","code":"image_not_ready"}"#)) {
        ProtocolError::Refused { reason } => assert!(reason.contains("image_not_ready: Image is not ready"), "{reason}"),
        other => panic!("{other:?}"),
    }
    let code = |status, code: &str| {
        let body = format!(r#"{{"success":false,"error":"no","code":"{code}"}}"#).into_bytes().leak();
        classify(&failure(status, body))
    };
    assert!(matches!(code(503, "not_enabled"), ProtocolError::Refused { .. }));
    assert!(matches!(code(503, "no_capacity"), ProtocolError::Unavailable { .. }));
    assert!(matches!(code(429, "rate_limited"), ProtocolError::RateLimited { .. }));
    assert!(matches!(code(404, "sandbox_not_found"), ProtocolError::NotFound { .. }));
    assert!(matches!(classify(&failure(401, b"Unauthorized")), ProtocolError::CredentialRejected { .. }));
}

// A command is one Archil process: the script, its environment and Archil's
// timeout in the start; its output in order; its exit status as Archil gives it.
#[tokio::test]
async fn commands_run_as_archil_processes() {
    let (provider, endpoint) = guest(|start, _| match start.command.as_str() {
        "slow" => vec![Server::Exit(Exit { status: TIMED_OUT, exit_code: None, exit_reason: None, cursor: 0, oom_killed: false })],
        "big" => vec![Server::Exit(Exit { status: FAILED, exit_code: Some(137), exit_reason: None, cursor: 0, oom_killed: true })],
        _ => vec![stdout(b"hello "), Server::Stderr(Output { offset: 0, data: b"warn".to_vec() }), stdout(b"world"), exit(3)],
    })
    .await;
    let output = Guest::run(&*provider, "sb", "echo", BTreeMap::from([("A", "1".to_owned())]), &credentials()).await.unwrap();
    assert_eq!(output.stdout(), b"hello world");
    assert_eq!((output.exit, output.timed_out, output.note.clone()), (Some(3), false, None));
    let start = endpoint.starts.lock().unwrap()[0].clone();
    assert_eq!((start.command.as_str(), start.timeout_seconds), ("echo", Some(5)));
    assert_eq!(start.env, BTreeMap::from([("A".to_owned(), "1".to_owned())]));
    let slow = Guest::run(&*provider, "sb", "slow", BTreeMap::new(), &credentials()).await.unwrap();
    assert!(slow.timed_out);
    let big = Guest::run(&*provider, "sb", "big", BTreeMap::new(), &credentials()).await.unwrap();
    assert!(big.note.unwrap().contains("ran out of memory"));
    // Archil runs every command as root: another user is refused.
    let request = ExecRequest { command: vec!["id".into()], user: Some(User { uid: 1000, gid: 1000 }) };
    assert!(matches!(provider.operations().exec.unwrap().exec("sb", request, &credentials()).await, Err(ProtocolError::Refused { .. })));
}

// Archil's refusal of a process, or of a connection to a sandbox that isn't running.
#[tokio::test]
async fn refused_processes() {
    let archil = Arc::new(ControlPlane::default());
    archil.put("sb", "paused", json!({}));
    let (dialer, mut listener) = drydock_transport::memory();
    tokio::spawn(async move {
        let stream = listener.accept().await.unwrap();
        // tungstenite's callback type, which this test does not choose.
        #[allow(clippy::result_large_err)]
        let accept = |_: &Request, mut response: Response| -> std::result::Result<Response, ErrorResponse> {
            response.headers_mut().insert(header::SEC_WEBSOCKET_PROTOCOL, PROTOCOL.parse().unwrap());
            Ok(response)
        };
        let mut socket = tokio_tungstenite::accept_hdr_async(stream, accept).await.unwrap();
        let _start = socket.next().await;
        let error = Server::Error(Error { code: "session_rejected".into(), message: "the sandbox moved".into() });
        socket.send(Message::binary(ServerFrame { channel_id: 1, body: Some(error) }.encode_to_vec())).await.unwrap();
    });
    let provider = module(archil.clone(), Arc::new(dialer));
    let paused = Guest::run(&*provider, "sb", "true", BTreeMap::new(), &credentials()).await;
    assert!(matches!(paused, Err(ProtocolError::Refused { ref reason }) if reason.contains("sandbox_not_running")), "{paused:?}");
    archil.moved("sb", "running", None);
    let moved = Guest::run(&*provider, "sb", "true", BTreeMap::new(), &credentials()).await;
    assert!(matches!(moved, Err(ProtocolError::Unavailable { .. })), "{moved:?}");
}

// Output past the initial window arrives, as the module grants Archil more
// and returns credit as it reads.
#[tokio::test]
async fn long_output_within_credit() {
    let (provider, _) = guest(|_, _| {
        let mut frames: Vec<Server> = (0..200).map(|_| stdout(&[b'x'; MAX_DATA])).collect();
        frames.push(exit(0));
        frames
    })
    .await;
    let output = Guest::run(&*provider, "sb", "cat big", BTreeMap::new(), &credentials()).await.unwrap();
    assert_eq!(output.stdout().len(), 200 * MAX_DATA);
}

// A file goes as Archil's SDKs send one: the upload script, its paths and
// octal mode in the environment, the bytes as stdin within credit.
#[tokio::test]
async fn files_upload_through_stdin() {
    let (provider, endpoint) = guest(|start, stdin| {
        let whole = start.command == UPLOAD && stdin.len() == 1 << 20 && stdin.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8);
        vec![exit(if whole { 0 } else { 1 })]
    })
    .await;
    let bytes: Vec<u8> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
    let file = GuestFile { path: "/opt/drydock/drydock-agent".into(), mode: 0o755 };
    provider.operations().files.unwrap().put("sb", file, bytes.into(), &credentials()).await.unwrap();
    let start = endpoint.starts.lock().unwrap()[0].clone();
    assert_eq!(start.env["ARCHIL_FILE_PARENT"], "/opt/drydock");
    assert_eq!(start.env["ARCHIL_FILE_TARGET"], "/opt/drydock/drydock-agent");
    assert_eq!(start.env["ARCHIL_FILE_TEMPLATE"], "/opt/drydock/.drydock-agent.drydock-upload.XXXXXX");
    assert_eq!(start.env["ARCHIL_FILE_MODE"], "755");
    assert!(endpoint.chunks.lock().unwrap().iter().all(|n| *n <= MAX_DATA));
    // A relative path names no place in the sandbox: refused before any call.
    let relative = GuestFile { path: "drydock-agent".into(), mode: 0o755 };
    let refused = provider.operations().files.unwrap().put("sb", relative, Bytes::from_static(b"x"), &credentials()).await;
    assert!(matches!(refused, Err(ProtocolError::Refused { .. })), "{refused:?}");
    assert_eq!(endpoint.starts.lock().unwrap().len(), 1);
}

/// Both uploads of [`concurrent_uploads_of_one_path_both_land_whole`] wait
/// here with half their bytes written.
static HALFWAY: std::sync::Barrier = std::sync::Barrier::new(2);

// Two uploads of one path at once, as two provisions of one label each put
// the agent: the stand-in runs Archil's command for real, under `sh` on this
// machine, and holds each with half its stdin written (more than a pipe
// holds, so both are already writing) until the other is there too. Both
// succeed, the file in place is one whole copy with its mode, it runs, and
// no temporary file is left beside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_uploads_of_one_path_both_land_whole() {
    fn sh(start: &Start, stdin: &[u8]) -> Vec<Server> {
        use std::{io::Write, process::Stdio};
        let mut child = std::process::Command::new("sh")
            .args(["-c", &start.command])
            .envs(&start.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let (first, rest) = stdin.split_at(stdin.len() / 2);
        input.write_all(first).unwrap();
        HALFWAY.wait();
        input.write_all(rest).unwrap();
        drop(input);
        let output = child.wait_with_output().unwrap();
        let mut answer = vec![Server::Stderr(Output { offset: 0, data: output.stderr })];
        answer.push(exit(output.status.code().unwrap_or(-1)));
        answer
    }
    use std::os::unix::fs::PermissionsExt;
    let (provider, _) = guest(sh).await;
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("opt/drydock/drydock-agent");
    let mut agent = b"#!/bin/sh\necho agent\nexit 0\n".to_vec();
    agent.resize(1 << 20, b'\n');
    let put = || async {
        let file = GuestFile { path: target.to_str().unwrap().into(), mode: 0o755 };
        provider.operations().files.unwrap().put("sb", file, Bytes::from(agent.clone()), &credentials()).await
    };
    let (a, b) = tokio::join!(put(), put());
    a.unwrap();
    b.unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), agent);
    assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777, 0o755);
    assert_eq!(std::process::Command::new(&target).output().unwrap().stdout, b"agent\n");
    let beside: Vec<_> = std::fs::read_dir(target.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(beside, ["drydock-agent"]);
}

// The relay is the agent's bridge as an Archil process: bytes in are its
// stdin, its stdout comes back, and closing the stream closes stdin.
#[tokio::test]
async fn relay_carries_the_bridge() {
    let (provider, endpoint) = guest(|_, _| vec![exit(0)]).await;
    assert!(matches!(provider.reach("sb", &credentials()).await.unwrap(), Reach::Relay { .. }));
    let mut stream = provider.relay("sb", &credentials()).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut answer = [0; 4];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"ping");
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());
    assert_eq!(endpoint.starts.lock().unwrap()[0].command, "exec /opt/drydock/drydock-agent --bridge");
}

// The relay drops the bridge's stderr but returns its credit, so a noisy
// stderr cannot use up Archil's window and stall stdout.
#[tokio::test]
async fn relay_returns_credit_for_stderr() {
    let (provider, _) = guest(|_, _| vec![exit(0)]).await;
    let mut stream = provider.relay("sb", &credentials()).await.unwrap();
    stream.write_all(b"noisy").await.unwrap();
    let mut answer = [0; 4];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut answer)).await.expect("stdout after the stderr").unwrap();
    assert_eq!(&answer, b"done");
}

// A process connection that never answers `started` is unavailable once the
// start's deadline passes, not a hang.
#[tokio::test(start_paused = true)]
async fn a_start_archil_never_answers_ends() {
    let archil = Arc::new(ControlPlane::default());
    archil.put("sb", "running", json!({}));
    let (dialer, mut listener) = drydock_transport::memory();
    tokio::spawn(async move {
        let stream = listener.accept().await.unwrap();
        // tungstenite's callback type, which this test does not choose.
        #[allow(clippy::result_large_err)]
        let accept = |_: &Request, mut response: Response| -> std::result::Result<Response, ErrorResponse> {
            response.headers_mut().insert(header::SEC_WEBSOCKET_PROTOCOL, PROTOCOL.parse().unwrap());
            Ok(response)
        };
        let mut socket = tokio_tungstenite::accept_hdr_async(stream, accept).await.unwrap();
        // Reads the start and says nothing.
        while socket.next().await.is_some() {}
    });
    let provider = module(archil, Arc::new(dialer));
    let silent = Guest::run(&*provider, "sb", "true", BTreeMap::new(), &credentials()).await;
    assert!(matches!(silent, Err(ProtocolError::Unavailable { ref reason, .. }) if reason.contains("did not start")), "{silent:?}");
}
