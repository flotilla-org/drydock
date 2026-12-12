//! The Sprites module against an in-process stand-in of Sprites 2 that
//! enforces the requests its reference documents
//! (https://api.sprites.dev/openapi.json?version=beta-2026-12-01 and
//! `ssh docs@sprites.dev`): every request carries the Bearer and the beta
//! header, names, labels, configs and network rules are checked as Sprites
//! checks them, a create of a name it holds is 409 (two sent together both
//! answer 201, as measured live), a get by id is 404, list
//! ignores a label filter, and the changefeed honours one. Where the
//! operator's trial of 2026-12-11 saw otherwise than the documents, the
//! stand-in does as the trial saw: a Sprite with network rules suspends.
//! The stand-in proves the module keeps to those documents; only the
//! operator's live run proves Sprites does.
use axum::{
    Router,
    body::to_bytes,
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use drydock_host::{module::*, sprites::SpritesModule};
use drydock_protocol::*;
use drydock_transport::{
    Listener,
    websocket::{
        tokio_tungstenite::{accept_hdr_async, tungstenite::Message},
        tungstenite::handshake::server::{ErrorResponse, Request as Upgrade, Response as Upgraded},
    },
};
use futures::{SinkExt, StreamExt};
use rigging_replay_testkit::http_contract::StandIn;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ORIGIN: &str = "https://api.sprites.dev";
const TOKEN: &str = "sprites-token";
const DIGEST: &str = "ubuntu@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const TOOLS: &str = "tools@sha256:2222222222222222222222222222222222222222222222222222222222222222";

/// One Sprite as the stand-in holds it.
#[derive(Clone)]
struct Held {
    labels: Vec<String>,
    status: String,
    config: Value,
    rules: Vec<Value>,
    updated_at_ms: i64,
    stop_reason: Option<Value>,
    last_start: Option<Value>,
    last_stop: Option<Value>,
}
#[derive(Default)]
struct Vendor {
    sprites: BTreeMap<String, Held>,
    /// What happened, in order: `create <name> start=<bool>`, `rules <name> <status>`,
    /// `start <name> rules=<n>`, `cold restart <name>`, and the rest.
    log: Vec<String>,
    created: Vec<Value>,
    files: BTreeMap<String, (String, Vec<u8>)>,
    /// When set, a suspend warm-stops the Sprite and says this reason.
    suspend_falls_back: Option<String>,
    /// When set, a start of a suspended Sprite boots it and says this reason.
    start_boots: Option<String>,
    /// How the create answers, when not as Sprites did live: `stream` an
    /// NDJSON stream whose last line is an error, `garbled` a 201 whose
    /// JSON body is not a Sprite.
    create_answer: Option<&'static str>,
    /// When set, reading this Sprite's network rules is a 503.
    policy_unavailable: Option<String>,
    /// Sprites whose rules are being changed, which refuses another change.
    updating: BTreeSet<String>,
    /// Sprites whose feed line says only their status changed, as Sprites'
    /// `stopping` and `warm_stopped` lines did live on 2026-12-12, their
    /// `updated_at_ms` the record's time before.
    untimed: BTreeSet<String>,
    clock: i64,
}
type Shared = Arc<Mutex<Vendor>>;

fn refusal(status: StatusCode, code: &str, message: &str) -> Response {
    (status, axum::Json(json!({"error": {"code": code, "message": message}}))).into_response()
}
fn ndjson(lines: Vec<Value>) -> Response {
    let body: String = lines.iter().map(|l| format!("{l}\n")).collect();
    ([(header::CONTENT_TYPE, "application/x-ndjson")], body).into_response()
}
fn record(name: &str, held: &Held) -> Value {
    let mut sprite = json!({
        "id": format!("sprite-{name}"), "name": name, "ref": format!("default/{name}"), "organization": "org",
        "labels": held.labels, "status": held.status, "config": held.config, "updated_at_ms": held.updated_at_ms,
        "url": null, "services": {},
    });
    for (key, value) in [("stop_reason", &held.stop_reason), ("last_start", &held.last_start), ("last_stop", &held.last_stop)] {
        sprite[key] = value.clone().unwrap_or(Value::Null);
    }
    sprite
}
/// "Starts with a letter or digit, then letters, digits, `_`, `.`, or `-`;
/// at most 64 bytes; no `--`."
fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
        && name.len() <= 64
        && !name.contains("--")
}
/// Sprites' label rule, as observed live on 2026-12-12; its reference does
/// not give it. A label starts with a letter or digit, then has letters,
/// digits, `_`, `.`, `:` and `-`, at most 128 bytes. The refusal names the
/// label's place.
fn label_refusal(labels: &[String]) -> Option<String> {
    labels.iter().enumerate().find_map(|(i, label)| {
        let mut bytes = label.bytes();
        let format =
            bytes.next().is_some_and(|b| b.is_ascii_alphanumeric()) && bytes.all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b));
        if label.len() > 128 {
            Some(format!("labels.{i} must be at most 128 bytes"))
        } else if !format {
            Some(format!("labels.{i} has invalid format"))
        } else {
            None
        }
    })
}
/// A network rule: a domain rule (`domain`, `action`), a preset
/// (`include`), or an address rule (`address`, `protocol`, `port`, never 53).
fn valid_rule(rule: &Value) -> std::result::Result<(), &'static str> {
    let keys: Vec<&str> = rule.as_object().ok_or("invalid_policy")?.keys().map(String::as_str).collect();
    if keys.iter().any(|k| !["domain", "action", "methods", "paths", "include", "address", "protocol", "port"].contains(k)) {
        return Err("unknown_policy_key");
    }
    if rule.get("domain").is_some() {
        return if ["allow", "deny"].contains(&rule["action"].as_str().unwrap_or("")) { Ok(()) } else { Err("invalid_policy") };
    }
    if rule.get("address").is_some() {
        let protocol = rule["protocol"].as_str().unwrap_or("");
        let port = rule["port"].as_u64();
        return match (protocol, port) {
            ("icmp", None) => Ok(()),
            ("tcp" | "udp", Some(port)) if port != 53 && port < 65536 => Ok(()),
            _ => Err("invalid_policy_address"),
        };
    }
    if rule.get("include").is_some() { Ok(()) } else { Err("invalid_policy") }
}

async fn serve(State(vendor): State<Shared>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let bearer = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    if bearer != Some(&format!("Bearer {TOKEN}")) {
        return refusal(StatusCode::UNAUTHORIZED, "unauthorized", "bad or expired token");
    }
    // "send the `Sprites-Api-Beta: 2026-12-01` header with every request"
    if parts.headers.get("sprites-api-beta").and_then(|v| v.to_str().ok()) != Some("2026-12-01") {
        return refusal(StatusCode::BAD_REQUEST, "beta_required", "Sprites 2 needs the Sprites-Api-Beta header");
    }
    let content_type = parts.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let query: BTreeMap<String, Vec<String>> =
        url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes()).into_owned().fold(BTreeMap::new(), |mut q, (k, v)| {
            q.entry(k).or_insert_with(Vec::new).push(v);
            q
        });
    let first = |key: &str| query.get(key).and_then(|v| v.first()).cloned();
    let bytes = to_bytes(body, 32 << 20).await.unwrap();
    let json_body = || serde_json::from_slice::<Value>(&bytes).ok().filter(|_| content_type.starts_with("application/json"));
    let path: Vec<String> = parts.uri.path().trim_start_matches('/').split('/').map(str::to_owned).collect();
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    if let ("POST", ["v1", "sprites", name, "policy", "network"]) = (parts.method.as_str(), &path[..]) {
        return put_rules(&vendor, name, json_body()).await;
    }
    if let ("POST", ["v1", "sprites"]) = (parts.method.as_str(), &path[..]) {
        return create(&vendor, json_body()).await;
    }
    let mut v = vendor.lock().unwrap();
    v.clock += 1;
    let now = v.clock;
    match (parts.method.as_str(), &path[..]) {
        ("GET", ["v1", "sprites"]) => {
            // Takes `prefix`, `max_results` (1 to 500) and `continuation_token`; a label is ignored.
            let max = first("max_results").and_then(|m| m.parse::<usize>().ok()).unwrap_or(50);
            if !(1..=500).contains(&max) {
                return refusal(StatusCode::BAD_REQUEST, "invalid_request", "max_results is 1 to 500");
            }
            // Pages of two at most, so a list follows the token.
            let skip = first("continuation_token").and_then(|t| t.parse::<usize>().ok()).unwrap_or(0);
            let all: Vec<_> = v.sprites.iter().map(|(n, h)| record(n, h)).collect();
            let page: Vec<_> = all.iter().skip(skip).take(max.min(2)).cloned().collect();
            let more = skip + page.len() < all.len();
            let next = more.then(|| (skip + page.len()).to_string());
            axum::Json(json!({"sprites": page, "data": page, "has_more": more, "next_continuation_token": next})).into_response()
        }
        ("GET", ["v1", "sprites", name]) => match v.sprites.get(*name) {
            Some(held) => axum::Json(record(name, held)).into_response(),
            None => refusal(StatusCode::NOT_FOUND, "sprite_not_found", "no such Sprite"),
        },
        ("DELETE", ["v1", "sprites", name]) => match v.sprites.remove(*name) {
            Some(_) => StatusCode::NO_CONTENT.into_response(),
            None => refusal(StatusCode::NOT_FOUND, "sprite_not_found", "no such Sprite"),
        },
        (_, ["v1", "sprites", name, rest @ ..]) if !v.sprites.contains_key(*name) => {
            let _ = rest;
            refusal(StatusCode::NOT_FOUND, "sprite_not_found", "no such Sprite")
        }
        ("GET", ["v1", "sprites", name, "policy", "network"]) if v.policy_unavailable.as_deref() == Some(*name) => {
            refusal(StatusCode::SERVICE_UNAVAILABLE, "control_plane_unavailable", "try again")
        }
        ("GET", ["v1", "sprites", name, "policy", "network"]) => axum::Json(json!({"rules": v.sprites[*name].rules})).into_response(),
        ("POST", ["v1", "sprites", name, "start"]) => {
            let boots = v.start_boots.clone();
            let held = v.sprites.get_mut(*name).unwrap();
            let from = held.status.clone();
            let line = match (from.as_str(), boots) {
                ("suspended", Some(reason)) => json!({"type": "vm", "status": "running", "from": "suspended", "reason": reason}),
                ("warm" | "suspended", None) => json!({"type": "sprite_resumed", "status": "running", "from": from}),
                _ => json!({"type": "vm", "status": "running", "from": from}),
            };
            held.last_start =
                Some(json!({"from": from, "resumed": line["type"] == "sprite_resumed", "reason": line.get("reason"), "at_ms": now}));
            held.status = "running".into();
            held.updated_at_ms = now;
            let rules = held.rules.len();
            v.log.push(format!("start {name} rules={rules}"));
            // A status line may follow the one that settles it.
            ndjson(vec![
                json!({"type": "sprite_status", "accepted": "start", "status": "booting"}),
                line,
                json!({"type": "sprite_status", "status": "running"}),
            ])
        }
        ("POST", ["v1", "sprites", name, "suspend"]) => {
            let fallback = v.suspend_falls_back.clone();
            let held = v.sprites.get_mut(*name).unwrap();
            let line = match (held.status.as_str(), fallback) {
                ("running", None) => {
                    held.status = "suspended".into();
                    json!({"type": "sprite_stopped", "status": "suspended", "mode": "suspend"})
                }
                ("running", Some(reason)) => {
                    held.status = "warm".into();
                    json!({"type": "sprite_stopped", "status": "warm_stopped", "mode": "warm", "reason": reason})
                }
                (status, _) => json!({"type": "sprite_stopped", "status": status, "reason": "not_running"}),
            };
            v.log.push(format!("suspend {name}"));
            let status = line["status"].clone();
            ndjson(vec![
                json!({"type": "sprite_status", "accepted": "suspend", "status": "suspending"}),
                line,
                json!({"type": "sprite_status", "status": status}),
            ])
        }
        ("POST", ["v1", "sprites", name, "exec"]) => {
            let Some(body) = json_body() else { return refusal(StatusCode::BAD_REQUEST, "invalid_request", "a JSON body") };
            let argv: Vec<String> = serde_json::from_value(body["argv"].clone()).unwrap_or_default();
            if argv.is_empty() || argv.len() > 128 || body["timeout_ms"].as_u64().is_some_and(|t| t > 600_000) {
                return refusal(StatusCode::BAD_REQUEST, "invalid_request", "argv, and timeout_ms at most 600000");
            }
            v.log.push(format!("exec {name} as {}", body["user"].as_str().unwrap_or("default")));
            let script = argv.last().cloned().unwrap_or_default();
            let status = json!({"type": "exec_status", "argv": argv, "status": "running"});
            // Errors arrive inside a 200 stream.
            match script.as_str() {
                "sleep forever" => ndjson(vec![
                    status,
                    json!({"type": "error", "error": {"code": "exec_timeout", "message": "Command timed out.", "request_id": "r"}}),
                ]),
                "broken" => ndjson(vec![status, json!({"type": "error", "error": {"code": "vm_unavailable", "message": "no VM"}})]),
                _ => ndjson(vec![
                    status,
                    json!({"type": "stdout", "data": format!("{script}\n")}),
                    json!({"type": "stderr", "data": "warning\n"}),
                    json!({"type": "exec", "exit_status": if script.starts_with("fail") { 3 } else { 0 }}),
                ]),
            }
        }
        ("PUT", ["v1", "sprites", name, "fs", "write"]) => {
            // "another type may be parsed as a form and the file written empty."
            if content_type != "application/octet-stream" || bytes.len() > 16 << 20 {
                return refusal(StatusCode::BAD_REQUEST, "invalid_request", "raw bytes, at most 16 MiB");
            }
            let (Some(path), Some(mode)) = (first("path"), first("mode")) else {
                return refusal(StatusCode::BAD_REQUEST, "invalid_request", "path and mode");
            };
            if !path.starts_with('/') || u32::from_str_radix(&mode, 8).is_err() {
                return refusal(StatusCode::BAD_REQUEST, "invalid_request", "an absolute path and an octal mode");
            }
            v.files.insert(format!("{name}:{path}"), (mode.clone(), bytes.to_vec()));
            axum::Json(json!({"path": path, "size": bytes.len(), "mode": mode})).into_response()
        }
        ("GET", ["v1", "changefeed"]) => {
            // The changefeed honours a label: only Sprites with it. A filter
            // is held to the labels' rule, as its labels are.
            let label = first("label");
            if let Some(message) = label_refusal(label.as_slice()) {
                return refusal(StatusCode::BAD_REQUEST, "invalid_request", &message);
            }
            let mut lines = vec![json!({"type": "changefeed_status", "status": "following"})];
            for (name, held) in &v.sprites {
                if label.as_ref().is_none_or(|l| held.labels.contains(l)) {
                    let changed = if v.untimed.contains(name) { json!(["status"]) } else { json!(["status", "updated_at_ms"]) };
                    lines.push(json!({"type": "sprite", "sprite": record(name, held), "changed": changed}));
                }
            }
            lines.push(json!({"type": "heartbeat", "at_ms": now}));
            lines.push(json!({"type": "sprite_deleted", "ref": "default/gone", "name": "gone", "cluster_id": "c"}));
            lines.push(json!({"type": "changefeed_status", "status": "timeout"}));
            ndjson(lines)
        }
        _ => refusal(StatusCode::NOT_FOUND, "not_found", "no such route"),
    }
}

/// A create. It takes a while, and Sprites does not hold the name until it
/// ends: two creates of one name sent together both answer 201, with the
/// one Sprite (measured live on 2026-12-12), while a create of a name
/// already held is 409.
async fn create(vendor: &Shared, body: Option<Value>) -> Response {
    let Some(body) = body else { return refusal(StatusCode::BAD_REQUEST, "invalid_request", "a JSON body") };
    let name = body["name"].as_str().unwrap_or("").to_lowercase();
    let labels: Vec<String> = serde_json::from_value(body["labels"].clone()).unwrap_or_default();
    if let Some(message) = label_refusal(&labels) {
        return refusal(StatusCode::BAD_REQUEST, "invalid_config", &message);
    }
    let config = &body["config"];
    let image = config["image_url"].as_str().unwrap_or("");
    let ok = valid_name(&name)
        && labels.len() <= 64
        && (image.contains('@') || image.rsplit_once(':').is_some_and(|(_, tag)| tag != "latest"))
        && config["max_cpus"].as_u64().is_some_and(|c| (1..=16).contains(&c))
        && config["max_ram_gb"].as_f64().is_some_and(|m| m > 0.0 && m <= 32.0)
        && config.get("max_disk_gb").is_none_or(|d| d.as_f64().is_some_and(|d| d > 0.0 && d <= 1024.0))
        && [json!(true), json!(false), json!("warm"), json!("suspend")].contains(&config["auto_idle"])
        && config.get("idle_timeout_ms").is_none_or(|t| t.as_u64().is_some_and(|t| (10_000..=86_400_000).contains(&t)))
        && config.get("init").is_none_or(|i| ["auto", "systemd", "none"].contains(&i.as_str().unwrap_or("")));
    if !ok {
        return refusal(StatusCode::BAD_REQUEST, "invalid_config", "the create does not meet Sprites' rules");
    }
    let start = body["start"].as_bool().unwrap_or(true);
    {
        let mut v = vendor.lock().unwrap();
        if v.sprites.contains_key(&name) {
            return refusal(StatusCode::CONFLICT, "conflict", &format!("A sprite named {name} already exists"));
        }
        v.log.push(format!("create {name} start={start}"));
        v.created.push(body.clone());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut v = vendor.lock().unwrap();
    v.clock += 1;
    let now = v.clock;
    let held = v.sprites.entry(name.clone()).or_insert_with(|| Held {
        labels,
        status: if start { "running" } else { "cold" }.into(),
        config: config.clone(),
        rules: vec![],
        updated_at_ms: now,
        stop_reason: None,
        last_start: None,
        last_stop: None,
    });
    // As Sprites answered live on 2026-12-12: 201, `application/json`,
    // the Sprite itself, with `"type": "sprite"` among its fields.
    let mut answer = record(&name, held);
    answer["type"] = json!("sprite");
    match v.create_answer {
        Some("stream") => ndjson(vec![
            json!({"type": "sprite_status", "status": "creating"}),
            json!({"type": "error", "error": {"code": "image_pull_failed", "message": "no such image"}}),
        ]),
        Some("garbled") => (StatusCode::CREATED, axum::Json(json!({"type": "sprite", "name": 7}))).into_response(),
        _ => (StatusCode::CREATED, axum::Json(answer)).into_response(),
    }
}

/// A Sprite's new rules. The change takes a while, and Sprites refuses
/// another change of the Sprite's rules meanwhile, as it did live on
/// 2026-12-12: 409 `network_policy_update_in_progress`.
async fn put_rules(vendor: &Shared, name: &str, body: Option<Value>) -> Response {
    let Some(body) = body else { return refusal(StatusCode::BAD_REQUEST, "invalid_request", "a JSON body") };
    let rules: Vec<Value> = serde_json::from_value(body["rules"].clone()).unwrap_or_default();
    if let Some(Err(code)) = rules.iter().map(valid_rule).find(std::result::Result::is_err) {
        return refusal(StatusCode::BAD_REQUEST, code, "a rule Sprites does not take");
    }
    {
        let mut v = vendor.lock().unwrap();
        if !v.sprites.contains_key(name) {
            return refusal(StatusCode::NOT_FOUND, "sprite_not_found", "no such Sprite");
        }
        if !v.updating.insert(name.to_owned()) {
            v.log.push(format!("rules {name} refused: in progress"));
            return refusal(StatusCode::CONFLICT, "network_policy_update_in_progress", "a network policy update is in progress");
        }
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut v = vendor.lock().unwrap();
    v.updating.remove(name);
    let status = v.sprites[name].status.clone();
    v.log.push(format!("rules {name} {status}"));
    // "Adding the first rules or removing all of them cold-restarts the Sprite."
    if status == "running" && v.sprites[name].rules.is_empty() != rules.is_empty() {
        v.log.push(format!("cold restart {name}"));
    }
    v.sprites.get_mut(name).unwrap().rules = rules.clone();
    axum::Json(json!({"rules": rules})).into_response()
}

/// Sprites' exec WebSocket, as its reference describes it without a TTY:
/// a text `session_info` first, then binary frames, each a stream byte (0
/// stdin, 4 stdin's end, sent; 1 stdout, 2 stderr, 3 exit, received). The
/// stand-in's command echoes its stdin to stdout and exits 0 at stdin's end.
async fn exec_socket(listener: &mut drydock_transport::MemoryListener, seen: Arc<Mutex<Option<(String, bool)>>>) {
    let stream = listener.accept().await.unwrap();
    // tungstenite fixes the callback's error type.
    #[allow(clippy::result_large_err)]
    let check = |request: &Upgrade, response: Upgraded| -> std::result::Result<Upgraded, ErrorResponse> {
        let headers = request.headers();
        let authorized = headers.get("authorization").and_then(|v| v.to_str().ok()) == Some(&format!("Bearer {TOKEN}"))
            && headers.get("sprites-api-beta").and_then(|v| v.to_str().ok()) == Some("2026-12-01");
        *seen.lock().unwrap() = Some((request.uri().to_string(), authorized));
        Ok(response)
    };
    let mut socket = accept_hdr_async(stream, check).await.unwrap();
    socket.send(Message::text(json!({"type": "session_info", "session_id": "s1", "tty": false}).to_string())).await.unwrap();
    while let Some(Ok(message)) = socket.next().await {
        let Message::Binary(frame) = message else { continue };
        match frame.split_first() {
            Some((0, bytes)) => socket.send(Message::binary([&[1][..], bytes].concat())).await.unwrap(),
            Some((4, _)) => {
                socket.send(Message::binary(vec![2, b'!'])).await.unwrap();
                socket.send(Message::binary(vec![3, 0])).await.unwrap();
                break;
            }
            _ => panic!("a frame the stand-in does not take"),
        }
    }
}

struct Harness {
    provider: Arc<dyn Provider>,
    vendor: Shared,
    listener: drydock_transport::MemoryListener,
    stand_in: StandIn,
}
async fn sprites(ownership: &str) -> Harness {
    sprites_named("fly", ownership).await
}
async fn sprites_named(instance: &str, ownership: &str) -> Harness {
    rigging_tls::install_default_provider();
    let vendor = Shared::default();
    let stand_in = StandIn::start(ORIGIN, Router::new().fallback(any(serve)).with_state(vendor.clone())).await;
    let (dialer, listener) = drydock_transport::memory();
    let module = SpritesModule::with_dialer(Arc::new(dialer));
    let config: ProviderConfiguration =
        serde_json::from_value(json!({"module": "sprites", "ownership": ownership, "settings": {}})).unwrap();
    let provider = module.configure(instance, &config, stand_in.http.clone()).await.unwrap();
    Harness { provider, vendor, listener, stand_in }
}
fn key() -> Credentials {
    Credentials::new(Some(Secret::new(TOKEN)))
}
fn request(label: &str, egress: EgressRequest) -> ProvisionRequest {
    let prepared = Prepared {
        provider: "fly".into(),
        id: DIGEST.into(),
        platform: Platform::new("linux", "amd64"),
        image_digest: DIGEST.into(),
        tools_digest: TOOLS.into(),
    };
    ProvisionRequest {
        label: label.into(),
        prepared,
        size: Size { cpus: 2.0, memory_bytes: 4 << 30, disk_bytes: Some(20 << 30) },
        egress,
        ssh_public_key: None,
        mounts: vec![],
    }
}
fn deny(hosts: &[&str]) -> EgressRequest {
    EgressRequest::DenyAll {
        direct: hosts.iter().map(|h| Destination::Host { host: HostAddress::try_from((*h).to_owned()).unwrap() }).collect(),
    }
}
impl Harness {
    async fn provision(&self, label: &str, egress: EgressRequest) -> Environment {
        self.provider.provision(request(label, egress), &key()).await.unwrap().into_inner()
    }
    fn log(&self) -> Vec<String> {
        self.vendor.lock().unwrap().log.clone()
    }
    fn held(&self, name: &str) -> Held {
        self.vendor.lock().unwrap().sprites[name].clone()
    }
}

// Launch creates the Sprite stopped, puts its rules on, then starts it:
// the rules are in force from its first boot, and it never runs a moment
// with open egress nor restarts cold for its first rules. Idle, it suspends.
// The Sprite's name, made from the label, is its id, and Sprites states the
// rules it holds, so the row is enforced.
#[tokio::test]
async fn launch_puts_rules_on_a_stopped_sprite_then_starts_it() {
    let h = sprites("shared_account").await;
    let row = h.provision("Crew/Vessel 1", deny(&["pypi.org"])).await;
    let name = row.id.clone();
    assert!(name.starts_with("crew-vessel-1-"), "{name}");
    assert_eq!(h.log(), [format!("create {name} start=false"), format!("rules {name} cold"), format!("start {name} rules=1")]);
    let created = h.vendor.lock().unwrap().created[0].clone();
    assert_eq!(created["config"]["auto_idle"], "suspend");
    assert_eq!(created["config"]["image_url"], DIGEST);
    assert_eq!(h.held(&name).rules, [json!({"domain": "pypi.org", "action": "allow"})]);
    assert_eq!((row.state, row.egress, row.label.as_deref()), (Observation::Running, Enforcement::Enforced, Some("Crew/Vessel 1")));
    assert_eq!(row.granted_size, Some(Size { cpus: 2.0, memory_bytes: 4 << 30, disk_bytes: Some(20 << 30) }));
}

// A create's answer is read by its content type. A stream's error line is
// the create's failure; a success whose body cannot be read leaves the
// Sprite made, by the name the module gave it, not unknown.
#[tokio::test]
async fn a_create_answer_is_read_by_its_content_type() {
    let h = sprites("shared_account").await;
    h.vendor.lock().unwrap().create_answer = Some("stream");
    let failure = h.provider.provision(request("streamed", EgressRequest::Open), &key()).await.unwrap_err();
    assert!(matches!(&failure.error, ProtocolError::Refused { reason } if reason.contains("no such image")), "{:?}", failure.error);
    h.vendor.lock().unwrap().create_answer = Some("garbled");
    let failure = h.provider.provision(request("garbled", EgressRequest::Open), &key()).await.unwrap_err();
    let made = h
        .log()
        .iter()
        .find_map(|l| {
            l.strip_prefix("create ").and_then(|l| l.strip_suffix(" start=false")).filter(|n| n.starts_with("garbled")).map(str::to_owned)
        })
        .unwrap();
    assert_eq!(failure.left, Left::Made { provider: "fly".into(), id: made });
}

// Open egress puts no rules on: the Sprite starts as created.
#[tokio::test]
async fn open_egress_sets_no_rules() {
    let h = sprites("shared_account").await;
    let row = h.provision("open", EgressRequest::Open).await;
    assert_eq!(h.log(), [format!("create {} start=false", row.id), format!("start {} rules=0", row.id)]);
    assert_eq!(row.egress, Enforcement::Advisory);
}

// Deny-all with nothing allowed is one rule that allows nothing.
#[tokio::test]
async fn deny_all_is_a_rule_allowing_nothing() {
    let h = sprites("shared_account").await;
    let row = h.provision("closed", deny(&[])).await;
    assert_eq!(h.held(&row.id).rules, [json!({"domain": "*", "action": "deny"})]);
    assert_eq!(row.egress, Enforcement::Enforced);
}

// Sprites refuses a second create of a name, so a second provision of a
// label finds the first Sprite, as Sprites holds it, and makes nothing.
#[tokio::test]
async fn a_second_provision_of_a_label_finds_its_sprite() {
    let h = sprites("shared_account").await;
    let first = h.provision("vessel", deny(&["pypi.org"])).await;
    let again = h.provider.provision(request("vessel", deny(&["pypi.org"])), &key()).await.unwrap();
    assert_eq!(again, Provisioned::Existing(first.clone()));
    assert_eq!(h.log().iter().filter(|l| l.starts_with("create")).count(), 1);
}

// Provisions of a label from two drydockds sharing an account converge on
// the one Sprite. Both creates answer 201, as Sprites does when they race,
// so both report it made; Sprites refuses a second change of its rules
// while one is in flight, and the provision refused leaves the rest to the
// other and reports the Sprite starting, for drydockd to wait on. The rules
// go on once, before the one start.
#[tokio::test]
async fn provisions_from_two_drydockds_end_on_one_sprite() {
    let h = sprites("shared_account").await;
    let key = key();
    let (a, b) = tokio::join!(
        h.provider.provision(request("vessel", deny(&["pypi.org"])), &key),
        h.provider.provision(request("vessel", deny(&["pypi.org"])), &key),
    );
    let (a, b) = (a.unwrap().into_inner(), b.unwrap().into_inner());
    assert_eq!(a.id, b.id);
    assert!([&a.state, &b.state].contains(&&Observation::Transitioning { phase: TransitionPhase::Starting }), "{a:?} {b:?}");
    let name = &a.id;
    let log = h.log();
    assert_eq!(log.iter().filter(|l| l.starts_with("create")).count(), 2, "{log:?}");
    assert!(log.contains(&format!("rules {name} refused: in progress")), "{log:?}");
    let steps: Vec<_> = log.iter().filter(|l| l.starts_with(&format!("rules {name} cold")) || l.starts_with("start")).collect();
    assert_eq!(steps, [&format!("rules {name} cold"), &format!("start {name} rules=1")]);
}

// Sprites' create is not exclusive under a race, so the module declares no
// exclusive label, and drydockd holds one provision of a label at a time:
// two concurrent provisions through drydockd make one Sprite, one answered
// created and the other existing.
#[tokio::test]
async fn drydockd_holds_concurrent_provisions_of_a_label_to_one_creation() {
    use drydock::api::{ConfigUpdate, ProviderApi};
    struct Via(Arc<dyn HttpClient>);
    #[async_trait::async_trait]
    impl Module for Via {
        fn version(&self) -> &str {
            "test"
        }
        async fn configure(&self, name: &str, config: &ProviderConfiguration, _: Arc<dyn HttpClient>) -> Result<Arc<dyn Provider>> {
            SpritesModule::with_dialer(Arc::new(drydock_transport::memory().0)).configure(name, config, self.0.clone()).await
        }
    }
    let h = sprites("shared_account").await;
    assert!(!h.provider.capabilities().exclusive_label);
    let host =
        drydock::runtime::Runtime::new(Registry::from([("sprites".into(), Arc::new(Via(h.stand_in.http.clone())) as Arc<dyn Module>)]));
    let configured = json!({"providers": {"fly": {"module": "sprites", "settings": {}, "ownership": "shared_account"}}});
    host.configure(ConfigUpdate::Replace(serde_json::from_value(configured).unwrap())).await.unwrap();
    host.credential("fly", Secret::new(TOKEN)).await.unwrap();
    let r = request("vessel", deny(&["pypi.org"]));
    let (a, b) = tokio::join!(ProviderApi::provision(&host, "fly", &r), ProviderApi::provision(&host, "fly", &r));
    let (a, b) = (a.unwrap(), b.unwrap());
    let created = [&a, &b].iter().filter(|p| matches!(p, Provisioned::Created(_))).count();
    let (a, b) = (a.into_inner(), b.into_inner());
    assert_eq!((created, a.id == b.id), (1, true), "{a:?} {b:?}");
    let creates = h.log().iter().filter(|l| l.starts_with("create")).count();
    assert_eq!(creates, 1);
}

// A Sprite named for the label that has never started is a launch cut
// short: a provision of the label finishes it, rules first.
#[tokio::test]
async fn a_launch_cut_short_is_finished_by_the_next_provision() {
    let h = sprites("shared_account").await;
    let row = h.provision("vessel", EgressRequest::Open).await;
    {
        let mut v = h.vendor.lock().unwrap();
        let held = v.sprites.get_mut(&row.id).unwrap();
        (held.status, held.last_start) = ("cold".into(), None);
        v.log.clear();
    }
    let again = h.provider.provision(request("vessel", deny(&["pypi.org"])), &key()).await.unwrap();
    let Provisioned::Existing(again) = again else { panic!("{again:?}") };
    assert_eq!((again.state, again.egress), (Observation::Running, Enforcement::Enforced));
    assert_eq!(h.log(), [format!("rules {} cold", row.id), format!("start {} rules=1", row.id)]);
}

// A Sprite named for the label that has started without the rules asked
// for is a conflict, not the Sprite asked for, and nothing starts it.
#[tokio::test]
async fn a_sprite_without_the_rules_asked_for_is_a_conflict() {
    let h = sprites("shared_account").await;
    h.provision("vessel", EgressRequest::Open).await;
    let failure = h.provider.provision(request("vessel", deny(&["pypi.org"])), &key()).await.unwrap_err();
    assert!(matches!(failure.error, ProtocolError::Conflict { .. }), "{:?}", failure.error);
    assert_eq!(h.log().iter().filter(|l| l.starts_with("start")).count(), 1);
}

// Sprites are keyed by name: the module asks by the name it gave, and a
// Sprite's own id is not one Sprites finds.
#[tokio::test]
async fn sprites_are_found_by_name_only() {
    let h = sprites("shared_account").await;
    let row = h.provision("vessel", EgressRequest::Open).await;
    assert_eq!(h.provider.inspect(&row.id, &key()).await.unwrap(), row);
    let id = format!("sprite-{}", row.id);
    assert!(matches!(h.provider.inspect(&id, &key()).await, Err(ProtocolError::NotFound { .. })));
    h.provider.destroy(&row.id, &key()).await.unwrap();
    assert!(matches!(h.provider.inspect(&row.id, &key()).await, Err(ProtocolError::NotFound { .. })));
}

// List ignores a label filter, so the module lists the organization, every
// page, and tags only its own Sprites, for drydockd to filter. Its own are
// read with their rules.
#[tokio::test]
async fn list_reads_every_page_and_tags_only_the_instances_sprites() {
    let h = sprites("shared_account").await;
    h.provision("a", deny(&["pypi.org"])).await;
    for label in ["b", "c"] {
        h.provision(label, EgressRequest::Open).await;
    }
    h.vendor.lock().unwrap().sprites.insert(
        "someone-else".into(),
        Held {
            labels: vec!["web".into()],
            status: "warm".into(),
            config: json!({}),
            rules: vec![],
            updated_at_ms: 1,
            stop_reason: None,
            last_start: None,
            last_stop: None,
        },
    );
    let rows = h.provider.list(&key()).await.unwrap();
    assert_eq!(rows.len(), 4);
    let tags = |row: &Environment| row.vendor.as_ref().unwrap().tags.clone();
    let foreign = rows.iter().find(|r| r.id == "someone-else").unwrap();
    assert_eq!((tags(foreign), &foreign.label), (None, &None));
    for row in rows.iter().filter(|r| r.id != "someone-else") {
        let tags = tags(row).unwrap();
        assert_eq!(tags[OWNER_TAG], "fly");
        assert_eq!(Some(&tags["flotilla.label"]), row.label.as_ref());
        // A listed Sprite states no rules, so they are read: list and
        // inspect report the same egress.
        assert_eq!(row, &h.provider.inspect(&row.id, &key()).await.unwrap());
    }
    assert_eq!(rows.iter().filter(|r| r.egress == Enforcement::Enforced).count(), 1);
}

// A Sprite whose rules cannot be read fails the list, rather than report it
// with egress it may not have; drydockd keeps what it holds.
#[tokio::test]
async fn a_list_whose_rules_cannot_be_read_fails() {
    let h = sprites("shared_account").await;
    let row = h.provision("a", deny(&["pypi.org"])).await;
    h.provision("b", EgressRequest::Open).await;
    h.vendor.lock().unwrap().policy_unavailable = Some(row.id);
    assert!(matches!(h.provider.list(&key()).await, Err(ProtocolError::Unavailable { .. })));
}

// A label is arbitrary text, and Sprites' labels take few characters: it is
// kept encoded within them and read back as it was, by list and inspect.
#[tokio::test]
async fn a_label_is_kept_encoded_and_read_back_verbatim() {
    let h = sprites("shared_account").await;
    let label = "Crew/vessel 1 ü_x:y";
    let row = h.provision(label, EgressRequest::Open).await;
    assert_eq!(h.held(&row.id).labels, ["flotilla.label:Crew_2fvessel_201_20_c3_bc_5fx_3ay", "drydock.provider:fly"]);
    assert_eq!(row.label.as_deref(), Some(label));
    assert_eq!(h.provider.inspect(&row.id, &key()).await.unwrap().label.as_deref(), Some(label));
    let listed = h.provider.list(&key()).await.unwrap();
    assert_eq!(listed[0].vendor.as_ref().unwrap().tags.as_ref().unwrap()["flotilla.label"], label);
}

// A label tag that is not exactly what the module would write is not the
// module's: the Sprite is not ours, and no label is guessed from it.
#[tokio::test]
async fn a_label_tag_that_does_not_decode_is_not_ours() {
    let h = sprites("shared_account").await;
    let row = h.provision("vessel", EgressRequest::Open).await;
    for (name, tag) in [("upper", "flotilla.label:a_41"), ("bad-hex", "flotilla.label:a_zz"), ("cut", "flotilla.label:a_c3")] {
        let held = Held { labels: vec![tag.into(), "drydock.provider:fly".into()], ..h.held(&row.id) };
        h.vendor.lock().unwrap().sprites.insert(name.into(), held);
    }
    for row in h.provider.list(&key()).await.unwrap().iter().filter(|r| r.id != row.id) {
        assert_eq!((&row.label, &row.vendor.as_ref().unwrap().tags), (&None, &None), "{}", row.id);
    }
}

// An instance name is arbitrary text too: the owner tag carries it encoded,
// and the changefeed is narrowed by that tag.
#[tokio::test]
async fn an_instance_name_is_encoded_in_the_owner_tag_and_feed_filter() {
    let h = sprites_named("my sprites", "shared_account").await;
    let mut r = request("vessel", EgressRequest::Open);
    r.prepared.provider = "my sprites".into();
    let row = h.provider.provision(r, &key()).await.unwrap().into_inner();
    assert_eq!(h.held(&row.id).labels, ["flotilla.label:vessel", "drydock.provider:my_20sprites"]);
    assert_eq!(row.vendor.unwrap().tags.unwrap()[OWNER_TAG], "my sprites");
    let mut text = String::new();
    h.provider.operations().feed.unwrap().open(&key()).await.unwrap().read_to_string(&mut text).await.unwrap();
    assert!(text.contains(&format!("\"name\":\"{}\"", row.id)), "{text}");
}

// On an owned account nothing is tagged, though the label is still read.
#[tokio::test]
async fn an_owned_account_tags_nothing() {
    let h = sprites("owned_account").await;
    let row = h.provision("vessel", EgressRequest::Open).await;
    assert_eq!(h.held(&row.id).labels, ["flotilla.label:vessel"]);
    assert_eq!((row.vendor.unwrap().tags, row.label.as_deref()), (None, Some("vessel")));
}

// Suspend keeps processes and memory, rules or none (as the trial saw);
// resume is a start, which carries a suspended Sprite on.
#[tokio::test]
async fn suspend_and_resume_keep_the_sprite_where_it_was() {
    let h = sprites("shared_account").await;
    let row = h.provision("vessel", deny(&["pypi.org"])).await;
    let token = SuspendResume::suspend(h.provider.operations().suspend_resume.unwrap(), &row.id, &key()).await.unwrap();
    assert_eq!(token.token.expose(), row.id);
    assert_eq!(h.held(&row.id).status, "suspended");
    h.provider.operations().suspend_resume.unwrap().resume(&row.id, token, &key()).await.unwrap();
    let row = h.provider.inspect(&row.id, &key()).await.unwrap();
    assert_eq!((row.state, row.vendor.unwrap().reason), (Observation::Running, None));
}

// A suspend that could not keep memory warm-stops the Sprite and says why:
// that is not a suspend, and is refused in Sprites' words.
#[tokio::test]
async fn a_suspend_sprites_turns_into_a_warm_stop_is_refused() {
    let h = sprites("shared_account").await;
    let row = h.provision("vessel", deny(&["pypi.org"])).await;
    h.vendor.lock().unwrap().suspend_falls_back = Some("network_policy".into());
    let ports = h.provider.operations();
    let error = ports.suspend_resume.unwrap().suspend(&row.id, &key()).await.unwrap_err();
    let ProtocolError::Refused { reason } = error else { panic!("{error:?}") };
    assert!(reason.contains("warm_stopped") && reason.contains("network_policy"), "{reason}");
}

// A start that booted a suspended Sprite rather than carry it on says so on
// the Sprite, and rows carry Sprites' words.
#[tokio::test]
async fn rows_say_when_a_start_booted_a_suspended_sprite() {
    let h = sprites("shared_account").await;
    let row = h.provision("vessel", EgressRequest::Open).await;
    let ports = h.provider.operations();
    let token = ports.suspend_resume.unwrap().suspend(&row.id, &key()).await.unwrap();
    h.vendor.lock().unwrap().start_boots = Some("memory_lost".into());
    ports.suspend_resume.unwrap().resume(&row.id, token, &key()).await.unwrap();
    let reason = h.provider.inspect(&row.id, &key()).await.unwrap().vendor.unwrap().reason.unwrap();
    assert_eq!(reason, "last start booted from suspended (memory_lost)");
}

// Causes are Sprites' own: a spend limit's stop is the provider's, an
// operator's pause is the provider's, and a null stop cause is no cause.
#[tokio::test]
async fn causes_are_reported_only_where_sprites_states_them() {
    let h = sprites("shared_account").await;
    let row = h.provision("vessel", EgressRequest::Open).await;
    let state = |status: &str, stop_reason: Option<Value>| {
        let mut v = h.vendor.lock().unwrap();
        let held = v.sprites.get_mut(&row.id).unwrap();
        (held.status, held.stop_reason, held.last_stop) = (status.into(), stop_reason, Some(json!({"reason": null})));
    };
    state("warm", None);
    assert_eq!(h.provider.inspect(&row.id, &key()).await.unwrap().state, Observation::Stopped { cause: None, kept: Some(Kept::Disk) });
    state("cold", Some(json!({"at": null, "reason": "spend_limit"})));
    assert_eq!(
        h.provider.inspect(&row.id, &key()).await.unwrap().state,
        Observation::Stopped { cause: Some(StopCause::PausedByProvider), kept: Some(Kept::Disk) }
    );
    state("paused", None);
    assert_eq!(
        h.provider.inspect(&row.id, &key()).await.unwrap().state,
        Observation::Stopped { cause: Some(StopCause::PausedByProvider), kept: Some(Kept::Memory) }
    );
}

// What a stopped Sprite kept is what Sprites' documentation says of its
// status: warm-stopped and stopped keep the disk, suspended keeps memory.
// A requested suspend passes through warm_stopped, which kept the disk.
#[tokio::test]
async fn a_stopped_row_says_what_its_status_keeps() {
    let h = sprites("shared_account").await;
    let row = h.provision("vessel", EgressRequest::Open).await;
    let ports = h.provider.operations();
    for (status, kept) in [("warm_stopped", Kept::Disk), ("stopped", Kept::Disk), ("suspended", Kept::Memory)] {
        let mut sprite = json!({"name": row.id, "status": status, "labels": [], "updated_at_ms": 1});
        sprite["labels"] = json!(h.held(&row.id).labels);
        let delivery = VendorDelivery {
            event: "feed".into(),
            delivery_id: status.into(),
            received_at: chrono::Utc::now().into(),
            body: json!({"type": "sprite", "sprite": sprite, "changed": ["status"]}),
        };
        let observed = ports.events.unwrap().event(delivery).await.unwrap();
        assert_eq!(observed[0].state, Some(Observation::Stopped { cause: None, kept: Some(kept) }), "{status}");
    }
    assert_eq!(h.provider.capabilities().stop_keeps, [Kept::Memory, Kept::Disk]);
}

// Exec runs the argv as root and reads Sprites' NDJSON lines: output, then
// the exit. A failing command is its status and output; a timeout, which
// Sprites sends as an error line inside a 200, is a timeout; another error
// line is the call's error.
#[tokio::test]
async fn exec_reads_sprites_lines() {
    let h = sprites("shared_account").await;
    let row = h.provision("vessel", EgressRequest::Open).await;
    let exec = h.provider.operations().exec.unwrap();
    let run = |script: &str| ExecRequest { command: vec!["sh".into(), "-c".into(), script.into()], user: None };
    let mut out = String::new();
    exec.exec(&row.id, run("hello"), &key()).await.unwrap().read_to_string(&mut out).await.unwrap();
    assert_eq!(out, "hello\nwarning\n");
    assert!(h.log().contains(&format!("exec {} as root", row.id)));
    let failed = exec.exec(&row.id, run("fail now"), &key()).await.err().unwrap();
    assert!(matches!(failed, ProtocolError::CommandFailed { exit_code: 3, .. }), "{failed:?}");
    let timed_out = exec.exec(&row.id, run("sleep forever"), &key()).await.err().unwrap();
    assert!(matches!(&timed_out, ProtocolError::CommandFailed { reason, .. } if reason.contains("timed out")), "{timed_out:?}");
    let broken = exec.exec(&row.id, run("broken"), &key()).await.err().unwrap();
    assert!(matches!(&broken, ProtocolError::Refused { reason } if reason.contains("vm_unavailable")), "{broken:?}");
}

// A file goes as raw bytes with its octal mode, its parents made.
#[tokio::test]
async fn files_are_written_raw_with_an_octal_mode() {
    let h = sprites("shared_account").await;
    let row = h.provision("vessel", EgressRequest::Open).await;
    let file = GuestFile { path: "/opt/drydock/drydock-agent".into(), mode: 0o755 };
    h.provider.operations().files.unwrap().put(&row.id, file, Bytes::from_static(b"\x7fELF"), &key()).await.unwrap();
    let files = h.vendor.lock().unwrap().files.clone();
    assert_eq!(files[&format!("{}:/opt/drydock/drydock-agent", row.id)], ("0755".to_owned(), b"\x7fELF".to_vec()));
}

// The relay is the agent's bridge on Sprites' exec WebSocket: stdin goes in
// stream 0 frames and ends with a stream 4 frame, stdout comes back in
// stream 1 frames, and the exit ends it; stderr and Sprites' session notes
// carry nothing of the stream.
#[tokio::test]
async fn the_relay_is_the_agents_bridge_on_the_exec_websocket() {
    let mut h = sprites("shared_account").await;
    let row = h.provision("vessel", EgressRequest::Open).await;
    let seen = Arc::new(Mutex::new(None));
    let mut listener = std::mem::replace(&mut h.listener, drydock_transport::memory().1);
    let server = tokio::spawn({
        let seen = seen.clone();
        async move { exec_socket(&mut listener, seen).await }
    });
    let mut stream = h.provider.relay(&row.id, &key()).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut echoed = [0; 4];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
    stream.shutdown().await.unwrap();
    let mut rest = vec![];
    stream.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty(), "{rest:?}");
    server.await.unwrap();
    let (uri, authorized) = seen.lock().unwrap().clone().unwrap();
    assert!(authorized);
    assert_eq!(uri, format!("/v1/sprites/{}/exec?cmd=%2Fopt%2Fdrydock%2Fdrydock-agent&cmd=--bridge&user=root", row.id));
}

fn kit_stopping() -> Observation {
    Observation::Transitioning { phase: TransitionPhase::Stopping }
}

// The changefeed is opened narrowed to the instance's label, which Sprites
// honours there. A Sprite's record is its state, at its update time when
// the line says that time changed with it; a
// deletion is gone with no cause; heartbeats and the feed's own status say
// nothing; an error line is unavailable.
#[tokio::test]
async fn the_changefeed_is_read_line_by_line() {
    let h = sprites("shared_account").await;
    let row = h.provision("vessel", EgressRequest::Open).await;
    let stopping = h.provision("stopping", EgressRequest::Open).await;
    let foreign = Held { labels: vec!["web".into()], ..h.held(&row.id) };
    {
        let mut v = h.vendor.lock().unwrap();
        v.sprites.insert("someone-else".into(), foreign);
        v.sprites.get_mut(&stopping.id).unwrap().status = "stopping".into();
        v.untimed.insert(stopping.id.clone());
    }
    let ports = h.provider.operations();
    let mut text = String::new();
    ports.feed.unwrap().open(&key()).await.unwrap().read_to_string(&mut text).await.unwrap();
    let mut observations = vec![];
    for line in text.lines() {
        let delivery = VendorDelivery {
            event: "feed".into(),
            delivery_id: "1.1".into(),
            received_at: chrono::Utc::now().into(),
            body: serde_json::from_str(line).unwrap(),
        };
        observations.extend(ports.events.unwrap().event(delivery).await.unwrap());
    }
    let held = h.held(&row.id);
    let at = |id: &str| observations.iter().find(|o| o.id == id).unwrap();
    assert_eq!(observations.len(), 3, "{observations:?}");
    assert_eq!(at(&row.id).state, Some(Observation::Running));
    assert_eq!(at(&row.id).timestamp, chrono::DateTime::from_timestamp_millis(held.updated_at_ms).map(Into::into));
    assert_eq!(at(&row.id).vendor.tags.as_ref().unwrap()[OWNER_TAG], "fly");
    // A line that does not say the record's time changed states no time.
    assert_eq!((&at(&stopping.id).state, &at(&stopping.id).timestamp), (&Some(kit_stopping()), &None));
    assert_eq!(at("gone").state, Some(Observation::Gone { cause: None }));
    // The feed's own failure is the delivery's: drydockd opens it again.
    let failed = VendorDelivery {
        event: "feed".into(),
        delivery_id: "1.2".into(),
        received_at: chrono::Utc::now().into(),
        body: json!({"type": "error", "error": {"code": "control_plane_unavailable", "message": "try again"}}),
    };
    assert!(matches!(ports.events.unwrap().event(failed).await, Err(ProtocolError::Unavailable { .. })));
}

// What Sprites cannot express is refused before any call, in its terms: an
// address range (Sprites' address rules name a port), DNS's port, sizes
// past Sprites' limits, and a label too long for a Sprite label encoded.
#[tokio::test]
async fn what_sprites_cannot_express_is_refused_before_any_call() {
    let h = sprites("shared_account").await;
    let cidr = EgressRequest::DenyAll { direct: vec![Destination::Cidr { cidr: Cidr::try_from("10.0.0.0/8".to_owned()).unwrap() }] };
    let dns = EgressRequest::DenyAll {
        direct: vec![Destination::HostPort { host: HostAddress::try_from("1.1.1.1".to_owned()).unwrap(), port: Port::new(53).unwrap() }],
    };
    let mut big = request("big", EgressRequest::Open);
    big.size.cpus = 17.0;
    // `flotilla.label:` and 114 bytes: one past Sprites' 128.
    let long = request(&"x".repeat(114), EgressRequest::Open);
    for r in [request("cidr", cidr), request("dns", dns), big, long] {
        let failure = h.provider.provision(r, &key()).await.unwrap_err();
        assert!(matches!(failure.error, ProtocolError::Refused { .. }), "{:?}", failure.error);
    }
    assert!(h.log().is_empty(), "{:?}", h.log());
}
