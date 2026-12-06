use authlens_endpoint::{EndpointAuth, valid_identifier, valid_token};
use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, patch, post},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs, io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;
use tower_http::services::{ServeDir, ServeFile};

type Shared = Arc<Mutex<LabState>>;
const PORTS: std::ops::RangeInclusive<u16> = 8081..=8087;
const MAX_EVENTS: usize = 1_500;
const MAX_LIVE_NETWORK_EVENTS: usize = MAX_EVENTS / 3;
const MAX_ANALYSIS_EVENTS: usize = 10_000;
const MAX_FINDINGS: usize = 100;
const MAX_NETWORK_EVENT_BATCH: usize = 250;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Event {
    sequence: u64,
    monitor_session_id: String,
    received_at_ms: u64,
    at_ms: u64,
    source: String,
    kind: String,
    detail: String,
    port: u16,
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_sensor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sensor_session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sensor_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_event_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_record_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_channel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    amount_minor: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    record_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_pair_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_duration_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    destination_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    direction: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns_query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_sent: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_received: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    packet_count: Option<u64>,
    cookie_anomaly: bool,
    role_change_attempt: bool,
    sql_injection_signal: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Finding {
    id: String,
    title: String,
    severity: String,
    source: String,
    evidence: String,
    first_ms: u64,
    last_ms: u64,
    count: usize,
    event_ids: Vec<u64>,
    technique: String,
    technique_name: String,
    #[serde(default = "default_triage_status")]
    triage_status: String,
    #[serde(default)]
    assignee: String,
    #[serde(default)]
    analyst_note: String,
    #[serde(default)]
    triage_updated_ms: Option<u64>,
}

fn default_triage_status() -> String {
    "new".to_owned()
}

#[derive(Clone)]
struct RuleOverride {
    enabled: bool,
    severity: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuleSetting {
    key: String,
    title: String,
    enabled: bool,
    severity: String,
    technique: String,
    technique_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateRule {
    enabled: bool,
    severity: String,
}

enum ArchiveWrite {
    Event(Event),
    Finding {
        sequence: u64,
        finding: Finding,
        session_id: String,
    },
    Flush(mpsc::SyncSender<Result<(), String>>),
}

#[derive(Default)]
struct LabState {
    events: VecDeque<Event>,
    live_signal_events: VecDeque<Event>,
    http_rule_events: VecDeque<Event>,
    host_rule_events: VecDeque<Event>,
    findings: VecDeque<Finding>,
    network_scan_windows: HashMap<String, NetworkScanWindow>,
    total_events: u64,
    session_events: u64,
    started_ms: u64,
    process_started_ms: u64,
    session_id: String,
    archive: Option<Connection>,
    archive_path: Option<PathBuf>,
    archive_stats: Arc<Mutex<Option<(Instant, ArchiveStats)>>>,
    archive_writer: Option<mpsc::Sender<ArchiveWrite>>,
    archive_errors: u64,
    writer_errors: Arc<AtomicU64>,
    sensor_events: HashSet<(String, u64)>,
    rule_settings: HashMap<String, RuleOverride>,
    sensor_heartbeats: HashMap<String, SensorHeartbeat>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SensorHeartbeat {
    sensor: String,
    pending_batches: Option<u64>,
    oldest_queued_ms: Option<u64>,
    read_errors: Option<usize>,
    #[serde(skip_deserializing)]
    received_ms: u64,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct LiveQuery {
    session_id: Option<String>,
    after: Option<u64>,
    monitor_started_ms: Option<u64>,
}

#[derive(Clone, Copy, Default)]
struct ArchiveStats {
    events: u64,
    finding_updates: u64,
    first_sequence: Option<u64>,
    bytes: u64,
}
#[derive(Default)]
struct NetworkScanWindow {
    events: VecDeque<NetworkScanSample>,
    ports: HashMap<u16, usize>,
    destinations: HashMap<String, usize>,
    last_finding_update_ms: u64,
}

struct NetworkScanSample {
    at_ms: u64,
    port: u16,
    destination: Option<String>,
}

impl NetworkScanWindow {
    fn observe(&mut self, event: &Event) -> (usize, usize, usize, bool) {
        while self
            .events
            .front()
            .is_some_and(|sample| event.at_ms.saturating_sub(sample.at_ms) > 30_000)
        {
            if let Some(expired) = self.events.pop_front() {
                if expired.port > 0 {
                    let remove = self.ports.get_mut(&expired.port).is_some_and(|count| {
                        *count -= 1;
                        *count == 0
                    });
                    if remove {
                        self.ports.remove(&expired.port);
                    }
                }
                if let Some(destination) = expired.destination {
                    let remove = self
                        .destinations
                        .get_mut(&destination)
                        .is_some_and(|count| {
                            *count -= 1;
                            *count == 0
                        });
                    if remove {
                        self.destinations.remove(&destination);
                    }
                }
            }
        }

        let destination = event.destination_ip.clone();
        let port = event.port;
        self.events.push_back(NetworkScanSample {
            at_ms: event.at_ms,
            port,
            destination: destination.clone(),
        });
        if port > 0 {
            *self.ports.entry(port).or_default() += 1;
        }
        if let Some(destination) = destination {
            *self.destinations.entry(destination).or_default() += 1;
        }

        let should_update = (self.ports.len() >= 10 || self.destinations.len() >= 5)
            && (self.last_finding_update_ms == 0
                || event.at_ms.saturating_sub(self.last_finding_update_ms) >= 1_000);
        if should_update {
            self.last_finding_update_ms = event.at_ms;
        }
        (
            self.ports.len(),
            self.destinations.len(),
            self.events.len(),
            should_update,
        )
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    events: Vec<Event>,
    #[serde(skip_serializing_if = "Option::is_none")]
    event_sequences: Option<Vec<u64>>,
    findings: Vec<Finding>,
    total_events: u64,
    session_id: String,
    started_ms: u64,
    monitor_started_ms: u64,
    server_time_ms: u64,
    first_sequence: Option<u64>,
    last_sequence: Option<u64>,
    events_outside_retention: u64,
    sensor_sequence_gaps: u64,
    target_url: String,
    persistence_enabled: bool,
    archived_events: u64,
    archived_finding_updates: u64,
    archive_first_sequence: Option<u64>,
    archive_errors: u64,
    archive_bytes: u64,
    analysis_window_events: usize,
    network_events_omitted: usize,
    capture_degraded: bool,
    sensor_heartbeats: Vec<SensorHeartbeat>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CaptureSession {
    id: String,
    title: String,
    notes: String,
    review: String,
    status: String,
    created_at_ms: u64,
    updated_at_ms: u64,
    event_count: u64,
    first_sequence: Option<u64>,
    last_sequence: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateCaptureSession {
    title: Option<String>,
    notes: Option<String>,
    review: Option<String>,
    status: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct EventPageQuery {
    before: Option<u64>,
    after: Option<u64>,
    limit: Option<usize>,
    source: Option<String>,
    destination: Option<String>,
    endpoint_id: Option<String>,
    flow_address: Option<IpAddr>,
    kind: Option<String>,
    session_id: Option<String>,
    query: Option<String>,
    from_ms: Option<u64>,
    to_ms: Option<u64>,
    #[serde(default)]
    all_sessions: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EventPage {
    events: Vec<Event>,
    has_more: bool,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HuntFilters {
    query: String,
    kind: String,
    source: String,
    destination: String,
    from_ms: Option<u64>,
    to_ms: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Hunt {
    id: String,
    title: String,
    hypothesis: String,
    filters: HuntFilters,
    created_at_ms: u64,
    updated_at_ms: u64,
    assessment: String,
    conclusion: String,
    reviewed_at_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveHunt {
    title: String,
    hypothesis: String,
    filters: HuntFilters,
}

#[derive(Deserialize)]
struct UpdateHuntReview {
    assessment: String,
    conclusion: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveBookmark {
    sequence: u64,
    session_id: String,
    note: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HuntBookmark {
    sequence: u64,
    session_id: String,
    note: String,
    created_at_ms: u64,
    event: Event,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SensorHealth {
    name: String,
    sensor_session_id: String,
    source: String,
    event_count: u64,
    first_sequence: u64,
    last_sequence: u64,
    sequence_gaps: u64,
    last_seen_ms: u64,
    status: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ObservedAsset {
    address: String,
    roles: String,
    event_count: u64,
    first_seen_ms: u64,
    last_seen_ms: u64,
    protocols: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ObservedEndpoint {
    id: String,
    address: String,
    last_seen_ms: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OperationalHealth {
    sensors: Vec<SensorHealth>,
    assets: Vec<ObservedAsset>,
    endpoints: Vec<ObservedEndpoint>,
    archive_errors: u64,
    active_session_id: String,
    sensor_heartbeats: Vec<SensorHeartbeat>,
    expect_sensors: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EndpointSoftware {
    name: String,
    version: String,
    publisher: String,
    source: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PostureCheck {
    key: String,
    title: String,
    status: String,
    severity: String,
    observed: String,
    expected: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EndpointInventory {
    endpoint_id: String,
    hostname: String,
    os_name: String,
    os_version: String,
    os_build: String,
    observed_at_ms: u64,
    installed_apps: Vec<EndpointSoftware>,
    checks: Vec<PostureCheck>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExposureVulnerability {
    id: String,
    aliases: Vec<String>,
    summary: String,
    severity: String,
    cvss: Option<f32>,
    fixed_version: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExposurePackage {
    name: String,
    version: String,
    ecosystem: String,
    source_file: String,
    vulnerabilities: Vec<ExposureVulnerability>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExposureScan {
    scan_id: String,
    endpoint_id: Option<String>,
    scanned_at_ms: u64,
    package_count: u64,
    packages: Vec<ExposurePackage>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EndpointExposure {
    inventories: Vec<EndpointInventory>,
    scans: Vec<ExposureScan>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportCount {
    label: String,
    count: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CaptureReport {
    generated_at_ms: u64,
    capture: CaptureSession,
    event_types: Vec<ReportCount>,
    top_sources: Vec<ReportCount>,
    findings: Vec<Finding>,
    http_errors: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventIdsQuery {
    session_id: String,
    event_ids: Vec<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateFinding {
    triage_status: String,
    assignee: String,
    analyst_note: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct IngestEvent {
    source: String,
    destination_ip: Option<String>,
    method: String,
    path: String,
    status: u16,
    action: Option<String>,
    actor: Option<String>,
    target: Option<String>,
    outcome: Option<String>,
    reason: Option<String>,
    user_agent: Option<String>,
    source_sensor: Option<String>,
    session_ref: Option<String>,
    actor_role: Option<String>,
    sensor_session_id: Option<String>,
    sensor_sequence: Option<u64>,
    amount_minor: Option<u64>,
    record_count: Option<u32>,
    credential_pair_ref: Option<String>,
    request_duration_ms: Option<u32>,
    cookie_anomaly: bool,
    role_change_attempt: bool,
    sql_injection_signal: bool,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct HostConnection {
    source: String,
    port: u16,
    source_port: Option<u16>,
    destination_ip: Option<String>,
    sensor_session_id: Option<String>,
    sensor_sequence: Option<u64>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct HostIcmp {
    source: String,
    target: String,
    icmp_type: u8,
    icmp_code: u8,
    firewall_action: String,
    observed_at_ms: Option<u64>,
    sensor_session_id: Option<String>,
    sensor_sequence: Option<u64>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct HostObservation {
    source: String,
    event_id: u32,
    record_id: u64,
    signal: String,
    channel: Option<String>,
    technique: Option<String>,
    actor: Option<String>,
    target: Option<String>,
    observed_at_ms: u64,
    sensor_session_id: String,
    sensor_sequence: u64,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct NetworkObservation {
    source_ip: String,
    destination_ip: String,
    source_port: Option<u16>,
    destination_port: Option<u16>,
    protocol: String,
    direction: String,
    dns_query: Option<String>,
    dns_type: Option<String>,
    dns_request: bool,
    dns_reply: bool,
    service_action: Option<ServiceAction>,
    service_status: Option<u16>,
    http_method: Option<String>,
    http_path: Option<String>,
    firewall_action: Option<String>,
    bytes_sent: Option<u64>,
    bytes_received: Option<u64>,
    packet_count: Option<u64>,
    observed_at_ms: Option<u64>,
    source_sensor: Option<String>,
    sensor_session_id: String,
    sensor_sequence: u64,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ServiceAction {
    HttpRequestObserved,
    HttpResponseObserved,
    SmtpVrfyObserved,
    SmtpExpnObserved,
    SmtpReplyObserved,
    IrcWelcomeObserved,
    VncGreetingObserved,
    MysqlGreetingObserved,
    SmbNegotiateObserved,
    RpcProgramLookupObserved,
    RpcProgramListObserved,
    NfsExportListObserved,
}

impl ServiceAction {
    fn action(self) -> &'static str {
        match self {
            Self::HttpRequestObserved => "http_request_observed",
            Self::HttpResponseObserved => "http_response_observed",
            Self::SmtpVrfyObserved => "smtp_vrfy_observed",
            Self::SmtpExpnObserved => "smtp_expn_observed",
            Self::SmtpReplyObserved => "smtp_reply_observed",
            Self::IrcWelcomeObserved => "irc_welcome_observed",
            Self::VncGreetingObserved => "vnc_greeting_observed",
            Self::MysqlGreetingObserved => "mysql_greeting_observed",
            Self::SmbNegotiateObserved => "smb_negotiate_observed",
            Self::RpcProgramLookupObserved => "rpc_program_lookup_observed",
            Self::RpcProgramListObserved => "rpc_program_list_observed",
            Self::NfsExportListObserved => "nfs_export_list_observed",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::HttpRequestObserved => "HTTP request",
            Self::HttpResponseObserved => "HTTP response",
            Self::SmtpVrfyObserved => "SMTP VRFY request",
            Self::SmtpExpnObserved => "SMTP EXPN request",
            Self::SmtpReplyObserved => "SMTP reply",
            Self::IrcWelcomeObserved => "IRC welcome",
            Self::VncGreetingObserved => "VNC server greeting",
            Self::MysqlGreetingObserved => "MySQL server greeting",
            Self::SmbNegotiateObserved => "SMB negotiation request",
            Self::RpcProgramLookupObserved => "RPC program lookup request",
            Self::RpcProgramListObserved => "RPC program list request",
            Self::NfsExportListObserved => "NFS export list request",
        }
    }

    fn is_server_reply(self) -> bool {
        matches!(
            self,
            Self::HttpResponseObserved
                | Self::SmtpReplyObserved
                | Self::IrcWelcomeObserved
                | Self::VncGreetingObserved
                | Self::MysqlGreetingObserved
        )
    }
}

fn raw_network_flow(event: &Event) -> bool {
    event.kind == "network"
        && matches!(
            event.action.as_deref(),
            None | Some("network_flow" | "dns_request_flow" | "dns_reply_flow")
        )
}

fn network_scan_candidate(event: &Event) -> bool {
    event.kind == "network"
        && matches!(event.action.as_deref(), None | Some("network_flow"))
        && event.port > 0
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NetworkObservationBatch {
    events: Vec<NetworkObservation>,
}

fn require_token(headers: &HeaderMap) -> Result<(), StatusCode> {
    let token = std::env::var("LAB_INGEST_TOKEN").map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if token.len() < 32
        || headers.get("x-lab-token").and_then(|v| v.to_str().ok()) != Some(token.as_str())
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

async fn ingest_connection(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<HostConnection>,
) -> StatusCode {
    if let Err(status) = require_token(&headers) {
        return status;
    }
    if input.source.parse::<IpAddr>().is_err()
        || !PORTS.contains(&input.port)
        || input.source_port.is_some_and(|port| port == 0)
        || input
            .destination_ip
            .as_deref()
            .is_some_and(|ip| ip.parse::<IpAddr>().is_err())
        || input
            .sensor_session_id
            .as_deref()
            .is_some_and(|id| !valid_hex(id, 24))
        || input.sensor_sequence.is_some_and(|sequence| sequence == 0)
        || input.sensor_session_id.is_some() != input.sensor_sequence.is_some()
    {
        return StatusCode::BAD_REQUEST;
    }
    let mut lab = state.lock().expect("lab state mutex poisoned");
    lab.record(Event {
        at_ms: now_ms(),
        source: input.source,
        kind: "connection".to_owned(),
        detail: format!("TCP connection to lab port {}", input.port),
        port: input.port,
        status: None,
        action: None,
        actor: None,
        target: None,
        outcome: None,
        reason: None,
        user_agent: None,
        source_sensor: Some("Windows lab proxy".to_owned()),
        destination_ip: input
            .destination_ip
            .or_else(|| std::env::var("LAB_BIND_IP").ok()),
        source_port: input.source_port,
        protocol: Some("TCP".to_owned()),
        direction: Some("inbound".to_owned()),
        sensor_session_id: input.sensor_session_id,
        sensor_sequence: input.sensor_sequence,
        ..Event::default()
    });
    StatusCode::NO_CONTENT
}

fn valid_dns_name(value: &str) -> bool {
    value.len() <= 253
        && !value.is_empty()
        && value.trim_end_matches('.').split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
                && label.as_bytes().first() != Some(&b'-')
                && label.as_bytes().last() != Some(&b'-')
        })
}

fn shannon_entropy(value: &str) -> f64 {
    if value.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for byte in value.bytes() {
        counts[byte as usize] += 1;
    }
    let length = value.len() as f64;
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let probability = *count as f64 / length;
            -probability * probability.log2()
        })
        .sum()
}

async fn ingest_network_event(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<NetworkObservation>,
) -> StatusCode {
    if let Err(status) = require_token(&headers) {
        return status;
    }
    let Ok(event) = network_observation_to_event(input) else {
        return StatusCode::BAD_REQUEST;
    };
    let mut lab = state.lock().expect("lab state mutex poisoned");
    lab.record(event);
    StatusCode::NO_CONTENT
}

async fn ingest_network_events(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<NetworkObservationBatch>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_token(&headers)
        .map_err(|status| (status, "Network sensor authentication failed".to_owned()))?;
    if input.events.is_empty() || input.events.len() > MAX_NETWORK_EVENT_BATCH {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("network event batches must contain 1–{MAX_NETWORK_EVENT_BATCH} events"),
        ));
    }
    let events = input
        .events
        .into_iter()
        .map(network_observation_to_event)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|status| (status, "Network event batch failed validation".to_owned()))?;
    state
        .lock()
        .expect("lab state mutex poisoned")
        .record_sensor_batch(events)
        .map_err(storage_error)?;
    Ok(StatusCode::NO_CONTENT)
}

fn network_observation_to_event(input: NetworkObservation) -> Result<Event, StatusCode> {
    let valid_protocol = matches!(input.protocol.as_str(), "TCP" | "UDP" | "ICMP" | "DNS");
    let valid_direction = matches!(input.direction.as_str(), "inbound" | "outbound" | "unknown");
    let dns_type_valid = input.dns_type.as_deref().is_none_or(|kind| {
        matches!(
            kind,
            "A" | "AAAA"
                | "TXT"
                | "NULL"
                | "MX"
                | "CNAME"
                | "SRV"
                | "NS"
                | "PTR"
                | "SOA"
                | "HTTPS"
                | "ANY"
        )
    });
    let firewall_outcome = match input.firewall_action.as_deref() {
        Some("ALLOW") => Some(("Allowed", "Allowed by Windows Firewall")),
        Some("DROP") => Some(("Blocked", "Dropped by Windows Firewall")),
        None => None,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let http_evidence = match (
        input.service_action,
        input.http_method.as_deref(),
        input.http_path.as_deref(),
    ) {
        (Some(ServiceAction::HttpRequestObserved), Some(method), Some(path))
            if input.protocol == "TCP"
                && matches!(
                    method,
                    "GET" | "HEAD" | "POST" | "OPTIONS" | "PUT" | "DELETE" | "TRACE" | "PATCH"
                )
                && path.starts_with('/')
                && path.len() <= 160
                && path
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'?' | b'#')) =>
        {
            Some((method, path))
        }
        (Some(ServiceAction::HttpRequestObserved), _, _) | (_, Some(_), _) | (_, _, Some(_)) => {
            return Err(StatusCode::BAD_REQUEST);
        }
        _ => None,
    };
    let valid_service = match input.service_action {
        Some(ServiceAction::SmtpVrfyObserved | ServiceAction::SmtpExpnObserved) => {
            input.protocol == "TCP" && input.destination_port == Some(25)
        }
        Some(ServiceAction::SmtpReplyObserved) => input.source_port == Some(25),
        Some(ServiceAction::IrcWelcomeObserved) => input.source_port == Some(6667),
        Some(ServiceAction::VncGreetingObserved) => {
            matches!(input.source_port, Some(5900..=5999))
        }
        Some(ServiceAction::MysqlGreetingObserved) => input.source_port == Some(3306),
        Some(ServiceAction::SmbNegotiateObserved) => {
            input.protocol == "TCP" && matches!(input.destination_port, Some(139 | 445))
        }
        Some(ServiceAction::RpcProgramListObserved | ServiceAction::RpcProgramLookupObserved) => {
            matches!(input.protocol.as_str(), "TCP" | "UDP") && input.destination_port == Some(111)
        }
        Some(ServiceAction::NfsExportListObserved) => {
            matches!(input.protocol.as_str(), "TCP" | "UDP")
        }
        _ => true,
    };
    let from_server = input
        .service_action
        .is_some_and(ServiceAction::is_server_reply);
    let http_response = matches!(
        input.service_action,
        Some(ServiceAction::HttpResponseObserved)
    );
    let valid_service_status = match input.service_action {
        Some(ServiceAction::HttpResponseObserved) => {
            matches!(input.service_status, Some(100..=599))
        }
        Some(ServiceAction::SmtpReplyObserved) => matches!(input.service_status, Some(252 | 502)),
        _ => input.service_status.is_none(),
    };
    let valid_dns_flow = match (input.dns_request, input.dns_reply) {
        (false, false) => true,
        (true, true) => false,
        (request, _) => {
            let dns_port = if request {
                input.destination_port
            } else {
                input.source_port
            };
            input.service_action.is_none()
                && dns_port == Some(53)
                && matches!(input.protocol.as_str(), "TCP" | "UDP")
        }
    };
    if input.source_ip.parse::<IpAddr>().is_err()
        || input.destination_ip.parse::<IpAddr>().is_err()
        || !valid_service
        || !valid_service_status
        || (from_server
            && (input.protocol != "TCP"
                || input.direction != "outbound"
                || input.source_port.is_none()))
        || !valid_dns_flow
        || !valid_protocol
        || !valid_direction
        || (input.protocol == "DNS" && !input.dns_query.as_deref().is_some_and(valid_dns_name))
        || (input.protocol != "DNS" && (input.dns_query.is_some() || input.dns_type.is_some()))
        || !dns_type_valid
        || input.source_port.is_some_and(|port| port == 0)
        || input.destination_port.is_some_and(|port| port == 0)
        || (matches!(input.protocol.as_str(), "TCP" | "UDP") && input.destination_port.is_none())
        || input
            .bytes_sent
            .is_some_and(|bytes| bytes > 1_000_000_000_000)
        || input
            .bytes_received
            .is_some_and(|bytes| bytes > 1_000_000_000_000)
        || input.packet_count.is_some_and(|count| count > 1_000_000)
        || !valid_field(&input.source_sensor, 80)
        || !valid_hex(&input.sensor_session_id, 24)
        || input.sensor_sequence == 0
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let received_at_ms = now_ms();
    let at_ms = input
        .observed_at_ms
        .filter(|value| {
            *value <= received_at_ms.saturating_add(5_000)
                && received_at_ms.saturating_sub(*value) <= 300_000
        })
        .unwrap_or(received_at_ms);
    let is_dns = input.protocol == "DNS";
    let dns_query = input
        .dns_query
        .as_deref()
        .map(|name| name.trim_end_matches('.').to_ascii_lowercase());
    let destination_port = input.destination_port.unwrap_or_default();
    let packet_summary = input
        .packet_count
        .filter(|count| *count > 1)
        .map_or_else(String::new, |count| format!(" · {count} firewall packets"));
    let flow_label = if input.packet_count.is_some_and(|count| count > 1) {
        "flow summary"
    } else {
        "flow"
    };
    let detail = if let Some((method, path)) = http_evidence {
        format!("{method} {path}")
    } else if let Some(action) = input.service_action {
        let (server, port) = if from_server {
            (&input.source_ip, input.source_port.unwrap_or_default())
        } else {
            (&input.destination_ip, destination_port)
        };
        let description = action.description();
        match input.service_status {
            Some(code) => format!("{description} {code} from {server}:{port}"),
            None => format!("{description} on {server}:{port}"),
        }
    } else if is_dns {
        format!(
            "DNS query {} ({}) {} → {}",
            dns_query.as_deref().unwrap_or_default(),
            input.dns_type.as_deref().unwrap_or("unspecified type"),
            input.source_ip,
            input.destination_ip
        )
    } else {
        format!(
            "{} {} {} {}{} → {}:{}{}{}",
            input.protocol,
            input.direction,
            flow_label,
            input.source_ip,
            input
                .source_port
                .map_or_else(String::new, |port| format!(":{port}")),
            input.destination_ip,
            destination_port,
            firewall_outcome
                .map_or_else(String::new, |(outcome, _)| format!(" · firewall {outcome}")),
            packet_summary
        )
    };
    Ok(Event {
        at_ms,
        source: input.source_ip,
        kind: if is_dns { "dns" } else { "network" }.to_owned(),
        detail,
        port: destination_port,
        status: input.service_status.filter(|_| http_response),
        action: Some(
            input
                .service_action
                .map(ServiceAction::action)
                .unwrap_or(if is_dns {
                    "dns_query"
                } else if input.dns_request {
                    "dns_request_flow"
                } else if input.dns_reply {
                    "dns_reply_flow"
                } else {
                    "network_flow"
                })
                .to_owned(),
        ),
        outcome: firewall_outcome
            .map(|(outcome, _)| outcome.to_owned())
            .or_else(|| input.service_action.map(|_| "Observed".to_owned())),
        reason: firewall_outcome.map(|(_, reason)| reason.to_owned()),
        target: Some(
            http_evidence
                .map(|(_, path)| path)
                .or(dns_query.as_deref())
                .unwrap_or(&input.destination_ip)
                .to_owned(),
        ),
        source_sensor: Some(
            input
                .source_sensor
                .unwrap_or_else(|| "network sensor".to_owned()),
        ),
        sensor_session_id: Some(input.sensor_session_id),
        sensor_sequence: Some(input.sensor_sequence),
        destination_ip: Some(input.destination_ip),
        source_port: input.source_port,
        protocol: Some(input.protocol),
        direction: Some(input.direction),
        dns_query,
        dns_type: input.dns_type,
        bytes_sent: input.bytes_sent,
        bytes_received: input.bytes_received,
        packet_count: input.packet_count,
        ..Event::default()
    })
}

async fn ingest_icmp(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<HostIcmp>,
) -> StatusCode {
    if let Err(status) = require_token(&headers) {
        return status;
    }
    let Ok(source) = input.source.parse::<IpAddr>() else {
        return StatusCode::BAD_REQUEST;
    };
    let Ok(target) = input.target.parse::<IpAddr>() else {
        return StatusCode::BAD_REQUEST;
    };
    let expected = std::env::var("LAB_BIND_IP").unwrap_or_default();
    if !source.is_ipv4() || !target.is_ipv4() || input.target != expected {
        return StatusCode::BAD_REQUEST;
    }
    if !matches!(input.firewall_action.as_str(), "ALLOW" | "DROP") {
        return StatusCode::BAD_REQUEST;
    }
    if input
        .sensor_session_id
        .as_deref()
        .is_some_and(|id| !valid_hex(id, 24))
        || input.sensor_sequence.is_some_and(|sequence| sequence == 0)
        || input.sensor_session_id.is_some() != input.sensor_sequence.is_some()
    {
        return StatusCode::BAD_REQUEST;
    }
    let received_at_ms = now_ms();
    let at_ms = input.observed_at_ms.filter(|observed| {
        *observed <= received_at_ms.saturating_add(5_000)
            && received_at_ms.saturating_sub(*observed) <= 300_000
    });
    let outcome = if input.firewall_action == "ALLOW" {
        "Allowed"
    } else {
        "Blocked"
    };
    let source_sensor = if outcome == "Allowed" {
        "Windows Firewall allowed-packet log"
    } else {
        "Windows Firewall dropped-packet log"
    };
    let suffix = outcome.to_ascii_lowercase();
    let (action, description) = match (input.icmp_type, input.icmp_code) {
        (8, 0) => ("icmp_echo_request", "ICMP echo request"),
        (0, 0) => ("icmp_echo_reply", "ICMP echo reply"),
        (3, _) => (
            "icmp_destination_unreachable",
            "ICMP destination unreachable",
        ),
        (11, _) => ("icmp_time_exceeded", "ICMP time exceeded"),
        _ => ("icmp_packet", "ICMP packet"),
    };
    let mut lab = state.lock().expect("lab state mutex poisoned");
    lab.record(Event {
        at_ms: at_ms.unwrap_or(received_at_ms),
        source: input.source,
        kind: "icmp".to_owned(),
        detail: format!(
            "{description} (type {}, code {})",
            input.icmp_type, input.icmp_code
        ),
        port: 0,
        status: None,
        action: Some(format!("{action}_{suffix}")),
        actor: None,
        target: Some(input.target.clone()),
        outcome: Some(outcome.to_owned()),
        reason: Some(if outcome == "Allowed" {
            "Allowed by Windows Firewall".to_owned()
        } else {
            "Dropped by Windows Firewall".to_owned()
        }),
        user_agent: None,
        source_sensor: Some(source_sensor.to_owned()),
        destination_ip: Some(input.target.clone()),
        protocol: Some("ICMP".to_owned()),
        direction: Some("inbound".to_owned()),
        sensor_session_id: input.sensor_session_id,
        sensor_sequence: input.sensor_sequence,
        ..Event::default()
    });
    StatusCode::NO_CONTENT
}

fn valid_field(value: &Option<String>, max: usize) -> bool {
    value
        .as_ref()
        .is_none_or(|text| text.len() <= max && !text.chars().any(char::is_control))
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_technique(value: &str) -> bool {
    let (base, subtechnique) = value.split_once('.').unwrap_or((value, ""));
    base.len() == 5
        && base.starts_with('T')
        && base[1..].bytes().all(|byte| byte.is_ascii_digit())
        && (subtechnique.is_empty()
            || (subtechnique.len() == 3 && subtechnique.bytes().all(|byte| byte.is_ascii_digit())))
}

async fn ingest(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<IngestEvent>,
) -> StatusCode {
    if let Err(status) = require_token(&headers) {
        return status;
    }
    if input.source.parse::<IpAddr>().is_err()
        || input
            .destination_ip
            .as_deref()
            .is_some_and(|ip| ip.parse::<IpAddr>().is_err())
        || input.method.len() > 12
        || input.path.len() > 180
        || !input.path.starts_with('/')
        || input.status < 100
        || input.status > 599
        || !input.method.bytes().all(|c| c.is_ascii_uppercase())
        || input.path.chars().any(char::is_control)
        || !valid_field(&input.action, 40)
        || !valid_field(&input.actor, 64)
        || !valid_field(&input.target, 160)
        || !valid_field(&input.outcome, 40)
        || !valid_field(&input.reason, 180)
        || !valid_field(&input.user_agent, 180)
        || !valid_field(&input.source_sensor, 40)
        || !valid_field(&input.actor_role, 24)
        || input
            .session_ref
            .as_deref()
            .is_some_and(|value| !valid_hex(value, 32))
        || input
            .credential_pair_ref
            .as_deref()
            .is_some_and(|value| !valid_hex(value, 32))
        || input
            .sensor_session_id
            .as_deref()
            .is_some_and(|value| !valid_hex(value, 24))
        || input.sensor_sequence.is_some_and(|sequence| sequence == 0)
        || input.sensor_session_id.is_some() != input.sensor_sequence.is_some()
        || input
            .amount_minor
            .is_some_and(|amount| amount > 100_000_000_000)
        || input.record_count.is_some_and(|count| count > 100_000)
        || input
            .request_duration_ms
            .is_some_and(|duration| duration > 600_000)
    {
        return StatusCode::BAD_REQUEST;
    }
    let event = Event {
        sequence: 0,
        monitor_session_id: String::new(),
        received_at_ms: 0,
        at_ms: now_ms(),
        source: input.source,
        kind: "http".to_owned(),
        detail: format!("{} {}", input.method, input.path),
        port: 8080,
        status: Some(input.status),
        action: input.action.clone(),
        actor: input.actor.clone(),
        target: input.target.clone(),
        outcome: input.outcome,
        reason: input.reason,
        user_agent: input.user_agent,
        source_sensor: input.source_sensor,
        session_ref: input.session_ref,
        actor_role: input.actor_role,
        sensor_session_id: input.sensor_session_id,
        sensor_sequence: input.sensor_sequence,
        host_event_id: None,
        host_record_id: None,
        host_channel: None,
        amount_minor: input.amount_minor,
        record_count: input.record_count,
        credential_pair_ref: input.credential_pair_ref,
        request_duration_ms: input.request_duration_ms,
        destination_ip: input
            .destination_ip
            .or_else(|| std::env::var("LAB_BIND_IP").ok()),
        protocol: Some("TCP".to_owned()),
        direction: Some("inbound".to_owned()),
        cookie_anomaly: input.cookie_anomaly,
        role_change_attempt: input.role_change_attempt,
        sql_injection_signal: input.sql_injection_signal,
        ..Event::default()
    };
    let mut lab = state.lock().expect("lab state mutex poisoned");
    lab.record(event.clone());
    if matches!(
        input.action.as_deref(),
        Some("login_failed" | "login_success")
    ) {
        let failures = lab
            .http_rule_events
            .iter()
            .filter(|item| {
                item.source == event.source
                    && item.detail == "POST /login"
                    && item.status == Some(401)
                    && event.at_ms.saturating_sub(item.at_ms) <= 600_000
            })
            .count();
        if failures >= 5 {
            if input.action.as_deref() == Some("login_failed") {
                lab.upsert(
                    format!("bank-login:{}", event.source),
                    "Repeated bank sign-in failures",
                    "Medium",
                    &event,
                    format!("{failures} failed sign-ins from this observed source in 10 minutes; latest attempted account: {}", event.actor.as_deref().filter(|s| !s.is_empty()).unwrap_or("unknown")),
                    failures,
                );
            } else {
                lab.upsert(
                    format!("bank-followup:{}", event.source),
                    "Bank sign-in after repeated failures",
                    "High",
                    &event,
                    format!(
                        "Account {} signed in after {failures} failures from this observed source",
                        event.actor.as_deref().unwrap_or("unknown")
                    ),
                    failures + 1,
                );
            }
        }
    }
    if input.action.as_deref() == Some("cross_account_read") {
        lab.upsert(
            format!(
                "bank-access:{}:{}:{}",
                event.source,
                event.actor.as_deref().unwrap_or("unknown"),
                event.target.as_deref().unwrap_or("unknown")
            ),
            "Cross-account statement access",
            "High",
            &event,
            format!(
                "{} read {} despite different account ownership",
                event.actor.as_deref().unwrap_or("unknown"),
                event.target.as_deref().unwrap_or("an account")
            ),
            1,
        );
    }
    StatusCode::NO_CONTENT
}

async fn ingest_host_event(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<HostObservation>,
) -> StatusCode {
    if let Err(status) = require_token(&headers) {
        return status;
    }
    let expected_source = std::env::var("LAB_BIND_IP").unwrap_or_default();
    let channel = input
        .channel
        .as_deref()
        .unwrap_or("Microsoft-Windows-PowerShell/Operational");
    let known_signal = match (channel, input.event_id, input.signal.as_str()) {
        ("Microsoft-Windows-PowerShell/Operational", 4104, "atomic_test_execution")
        | ("Microsoft-Windows-PowerShell/Operational", 4104, "powershell_encoded_command")
        | ("Microsoft-Windows-PowerShell/Operational", 4104, "powershell_download_cradle")
        | ("Microsoft-Windows-PowerShell/Operational", 4104, "powershell_defense_evasion")
        | ("Microsoft-Windows-PowerShell/Operational", 4104, "powershell_log_clear")
        | ("Microsoft-Windows-PowerShell/Operational", 4104, "windows_eventlog_disabled")
        | ("Security", 4720, "windows_account_created")
        | ("Security", 4728 | 4732 | 4756, "windows_privileged_group_member_added")
        | ("Security", 4698, "windows_scheduled_task_created")
        | ("Security", 1102, "windows_log_cleared")
        | ("Security", 1100 | 4719, "windows_eventlog_disabled")
        | ("Microsoft-Windows-TaskScheduler/Operational", 106, "windows_scheduled_task_created")
        | ("System", 7040, "windows_eventlog_disabled") => true,
        _ => false,
    };
    if input.source.parse::<IpAddr>().is_err()
        || input.source != expected_source
        || input.record_id == 0
        || !known_signal
        || !valid_field(&input.channel, 80)
        || !valid_field(&input.actor, 64)
        || !valid_field(&input.target, 160)
        || input.sensor_sequence == 0
        || !valid_hex(&input.sensor_session_id, 24)
        || input
            .technique
            .as_deref()
            .is_some_and(|technique| !valid_technique(technique))
    {
        return StatusCode::BAD_REQUEST;
    }
    let received_at_ms = now_ms();
    let observed_at_ms = if input.observed_at_ms <= received_at_ms.saturating_add(5_000)
        && received_at_ms.saturating_sub(input.observed_at_ms) <= 300_000
    {
        input.observed_at_ms
    } else {
        received_at_ms
    };
    let label = match input.signal.as_str() {
        "atomic_test_execution" => "Atomic Red Team test runner",
        "powershell_encoded_command" => "Encoded PowerShell command pattern",
        "powershell_download_cradle" => "PowerShell download cradle pattern",
        "powershell_defense_evasion" => "PowerShell Defender preference change",
        "powershell_log_clear" => "PowerShell event-log clearing pattern",
        "windows_account_created" => "Windows account created",
        "windows_privileged_group_member_added" => "Windows group membership changed",
        "windows_scheduled_task_created" => "Windows scheduled task created",
        "windows_log_cleared" => "Windows Security log cleared",
        "windows_eventlog_disabled" => "Windows Event Log configuration changed",
        _ => unreachable!(),
    };
    let event = Event {
        at_ms: observed_at_ms,
        source: input.source,
        kind: "host".to_owned(),
        detail: format!("Windows event {}: {label}", input.event_id),
        port: 0,
        status: None,
        action: Some(input.signal),
        actor: input.actor,
        target: input.target.or(input.technique),
        outcome: Some("Observed".to_owned()),
        reason: Some("Script contents and command lines withheld".to_owned()),
        user_agent: None,
        source_sensor: Some(channel.to_owned()),
        sensor_session_id: Some(input.sensor_session_id),
        sensor_sequence: Some(input.sensor_sequence),
        host_event_id: Some(input.event_id),
        host_record_id: Some(input.record_id),
        host_channel: Some(channel.to_owned()),
        ..Event::default()
    };
    let mut lab = state.lock().expect("lab state mutex poisoned");
    lab.record(event);
    StatusCode::NO_CONTENT
}

async fn ingest_endpoint_auth(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<EndpointAuth>,
) -> StatusCode {
    let Ok(token) = std::env::var("AUTHLENS_ENDPOINT_TOKEN") else {
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    if !valid_token(&token)
        || headers
            .get("x-endpoint-token")
            .and_then(|value| value.to_str().ok())
            != Some(&token)
    {
        return StatusCode::UNAUTHORIZED;
    }
    if !valid_identifier(&input.endpoint_id, 64)
        || !valid_identifier(&input.account, 64)
        || input.endpoint_address.is_unspecified()
        || input.endpoint_address.is_multicast()
        || input.client_address.is_unspecified()
        || input.client_address.is_multicast()
        || input.received_at_ms == 0
        || !valid_hex(&input.sensor_session_id, 24)
        || input.sensor_sequence == 0
        || input.sensor_sequence > i64::MAX as u64
    {
        return StatusCode::BAD_REQUEST;
    }

    let outcome = input.outcome.outcome();
    let event = Event {
        at_ms: input.received_at_ms.min(now_ms()),
        source: input.client_address.to_string(),
        destination_ip: Some(input.endpoint_address.to_string()),
        kind: "host".to_owned(),
        detail: format!("SSH · {}", input.outcome.label()),
        action: Some(if outcome == "failed" { "ssh_login_failed" } else { "ssh_login_succeeded" }.to_owned()),
        actor: Some(input.account),
        outcome: Some(outcome.to_owned()),
        reason: Some("Login outcome reported in unauthenticated legacy syslog; timestamp is collector receipt".to_owned()),
        endpoint_id: Some(input.endpoint_id.clone()),
        target: Some(input.endpoint_id),
        source_sensor: Some("Legacy syslog (SSH)".to_owned()),
        host_channel: Some("sshd".to_owned()),
        sensor_session_id: Some(input.sensor_session_id),
        sensor_sequence: Some(input.sensor_sequence),
        ..Event::default()
    };
    match tokio::task::spawn_blocking(move || {
        state
            .lock()
            .expect("lab state mutex poisoned")
            .record_sensor_batch(vec![event])
    })
    .await
    {
        Ok(Ok(())) => StatusCode::NO_CONTENT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before 1970")
        .as_millis() as u64
}

fn new_session_id() -> String {
    format!(
        "{:x}-{:x}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        std::process::id()
    )
}

fn is_probe_path(event: &Event) -> bool {
    event.kind == "http"
        && (event.status == Some(404)
            || (event.status == Some(302)
                && event.action.as_deref() == Some("authentication_required")))
}

fn is_protected_csrf_failure(event: &Event) -> bool {
    event.kind == "http"
        && event.status == Some(403)
        && event.action.as_deref() == Some("csrf_validation_failed")
        && matches!(
            event.detail.as_str(),
            "POST /transfer" | "POST /admin/export" | "POST /logout"
        )
}

fn write_archive_batch(archive: &mut Connection, writes: &[ArchiveWrite]) -> io::Result<()> {
    let transaction = archive.transaction().map_err(io::Error::other)?;
    for write in writes {
        match write {
            ArchiveWrite::Event(event) => {
                let accepted = if let (Some(sensor_session_id), Some(sensor_sequence)) =
                    (&event.sensor_session_id, event.sensor_sequence)
                {
                    transaction
                        .execute(
                            "INSERT OR IGNORE INTO sensor_events
                             (sensor_session_id, sensor_sequence, monitor_session_id, event_sequence)
                             VALUES (?1, ?2, ?3, ?4)",
                            params![
                                sensor_session_id,
                                sensor_sequence,
                                event.monitor_session_id,
                                event.sequence
                            ],
                        )
                        .map_err(io::Error::other)?
                        == 1
                } else {
                    true
                };
                if !accepted {
                    continue;
                }
                transaction
                    .execute(
                        "INSERT INTO events (sequence, json) VALUES (?1, ?2)",
                        params![
                            event.sequence,
                            serde_json::to_string(event).map_err(io::Error::other)?
                        ],
                    )
                    .map_err(io::Error::other)?;
                transaction
                    .execute(
                        "UPDATE capture_sessions
                         SET event_count = event_count + 1, updated_at_ms = ?2 WHERE id = ?1",
                        params![event.monitor_session_id, event.received_at_ms],
                    )
                    .map_err(io::Error::other)?;
            }
            ArchiveWrite::Finding {
                sequence,
                finding,
                session_id,
            } => {
                transaction
                    .execute(
                        "INSERT OR REPLACE INTO finding_history
                         (sequence, id, json, session_id) VALUES (?1, ?2, ?3, ?4)",
                        params![
                            sequence,
                            finding.id,
                            serde_json::to_string(finding).map_err(io::Error::other)?,
                            session_id
                        ],
                    )
                    .map_err(io::Error::other)?;
            }
            ArchiveWrite::Flush(_) => {}
        }
    }
    transaction.commit().map_err(io::Error::other)
}

fn start_archive_writer(
    archive_path: PathBuf,
    errors: Arc<AtomicU64>,
) -> io::Result<mpsc::Sender<ArchiveWrite>> {
    let mut archive = Connection::open(archive_path).map_err(io::Error::other)?;
    archive
        .busy_timeout(Duration::from_secs(5))
        .map_err(io::Error::other)?;
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .name("authlens-archive".to_owned())
        .spawn(move || {
            while let Ok(first) = receiver.recv() {
                let mut writes = vec![first];
                while writes.len() < 500 {
                    let Ok(next) = receiver.try_recv() else {
                        break;
                    };
                    writes.push(next);
                }
                let result =
                    write_archive_batch(&mut archive, &writes).map_err(|error| error.to_string());
                if let Err(error) = &result {
                    errors.fetch_add(1, Ordering::Relaxed);
                    eprintln!("Could not archive event batch: {error}");
                }
                for write in writes {
                    if let ArchiveWrite::Flush(done) = write {
                        let _ = done.send(result.clone());
                    }
                }
            }
        })
        .map_err(io::Error::other)?;
    Ok(sender)
}

impl LabState {
    fn load(archive_path: PathBuf) -> io::Result<Self> {
        let mut state = Self::default();
        if let Some(parent) = archive_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let archive = Connection::open(&archive_path).map_err(io::Error::other)?;
        archive
            .busy_timeout(Duration::from_secs(5))
            .map_err(io::Error::other)?;
        archive
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS events (sequence INTEGER PRIMARY KEY, json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sensor_events (
                sensor_session_id TEXT NOT NULL, sensor_sequence INTEGER NOT NULL,
                monitor_session_id TEXT NOT NULL, event_sequence INTEGER NOT NULL,
                PRIMARY KEY(sensor_session_id, sensor_sequence)
            );
            CREATE TABLE IF NOT EXISTS finding_history (sequence INTEGER NOT NULL, id TEXT NOT NULL, json TEXT NOT NULL, session_id TEXT NOT NULL DEFAULT '', PRIMARY KEY(sequence, id));
            CREATE TABLE IF NOT EXISTS rule_settings (
                rule_key TEXT PRIMARY KEY, enabled INTEGER NOT NULL,
                severity TEXT NOT NULL, updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS capture_sessions (
                id TEXT PRIMARY KEY, title TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '',
                review TEXT NOT NULL DEFAULT 'unreviewed', status TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
                event_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS hunts (
                id TEXT PRIMARY KEY, title TEXT NOT NULL, hypothesis TEXT NOT NULL,
                filters_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS hunt_bookmarks (
                hunt_id TEXT NOT NULL, sequence INTEGER NOT NULL, session_id TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '', created_at_ms INTEGER NOT NULL,
                PRIMARY KEY(hunt_id, sequence)
            );
            CREATE TABLE IF NOT EXISTS hunt_reviews (
                hunt_id TEXT PRIMARY KEY, assessment TEXT NOT NULL,
                conclusion TEXT NOT NULL, reviewed_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS endpoint_inventory (
                endpoint_id TEXT PRIMARY KEY, observed_at_ms INTEGER NOT NULL, json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS exposure_scans (
                scan_id TEXT PRIMARY KEY, endpoint_id TEXT NOT NULL DEFAULT '',
                scanned_at_ms INTEGER NOT NULL, json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS exposure_scans_time ON exposure_scans(scanned_at_ms DESC);
            CREATE INDEX IF NOT EXISTS events_session_sequence ON events(json_extract(json, '$.monitorSessionId'), sequence);
            CREATE INDEX IF NOT EXISTS events_source_sequence ON events(json_extract(json, '$.source'), sequence);
            CREATE INDEX IF NOT EXISTS events_kind_sequence ON events(json_extract(json, '$.kind'), sequence);
            CREATE INDEX IF NOT EXISTS events_time_sequence ON events(json_extract(json, '$.atMs'), sequence);
            CREATE INDEX IF NOT EXISTS events_session_kind_sequence ON events(json_extract(json, '$.monitorSessionId'), json_extract(json, '$.kind'), sequence);
            CREATE INDEX IF NOT EXISTS events_endpoint_sequence ON events(json_extract(json, '$.endpointId'), sequence) WHERE json_extract(json, '$.endpointId') IS NOT NULL;",
            )
            .map_err(io::Error::other)?;
        let has_session_id = {
            let mut columns = archive
                .prepare("PRAGMA table_info(finding_history)")
                .map_err(io::Error::other)?;
            let rows = columns
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(io::Error::other)?;
            rows.filter_map(Result::ok)
                .any(|column| column == "session_id")
        };
        if !has_session_id {
            archive
                .execute(
                    "ALTER TABLE finding_history ADD COLUMN session_id TEXT NOT NULL DEFAULT ''",
                    [],
                )
                .map_err(io::Error::other)?;
        }
        archive
            .execute(
                "INSERT OR IGNORE INTO sensor_events
                     (sensor_session_id, sensor_sequence, monitor_session_id, event_sequence)
                     SELECT json_extract(json, '$.sensorSessionId'),
                            json_extract(json, '$.sensorSequence'),
                            json_extract(json, '$.monitorSessionId'), sequence
                     FROM events
                     WHERE json_extract(json, '$.sensorSessionId') IS NOT NULL
                       AND json_extract(json, '$.sensorSequence') IS NOT NULL",
                [],
            )
            .map_err(io::Error::other)?;
        let archived_max: Option<u64> = archive
            .query_row("SELECT MAX(sequence) FROM events", [], |row| row.get(0))
            .map_err(io::Error::other)?;
        state.total_events = state.total_events.max(archived_max.unwrap_or(0));
        archive.execute("UPDATE finding_history SET session_id = COALESCE((SELECT json_extract(events.json,'$.monitorSessionId') FROM events WHERE events.sequence=finding_history.sequence),'') WHERE session_id=''", []).map_err(io::Error::other)?;
        archive.execute(
            "INSERT OR IGNORE INTO capture_sessions (id, title, status, created_at_ms, updated_at_ms, event_count)
             SELECT json_extract(json, '$.monitorSessionId'), 'Capture ' || substr(json_extract(json, '$.monitorSessionId'), 1, 8),
                    'investigation', MIN(received), MAX(received), COUNT(*)
             FROM (SELECT json, COALESCE(NULLIF(json_extract(json, '$.receivedAtMs'), 0), json_extract(json, '$.atMs')) AS received FROM events)
             WHERE json_extract(json, '$.monitorSessionId') IS NOT NULL AND json_extract(json, '$.monitorSessionId') != ''
             GROUP BY json_extract(json, '$.monitorSessionId')",
            [],
        ).map_err(io::Error::other)?;
        archive.execute(
            "UPDATE capture_sessions SET event_count = (
                SELECT COUNT(*) FROM events WHERE json_extract(events.json, '$.monitorSessionId') = capture_sessions.id
            )",
            [],
        ).map_err(io::Error::other)?;
        let mut active_id: Option<String> = archive.query_row(
            "SELECT id FROM capture_sessions WHERE status = 'active' ORDER BY updated_at_ms DESC LIMIT 1",
            [], |row| row.get(0),
        ).optional().map_err(io::Error::other)?;
        if active_id.is_none() {
            active_id = archive.query_row(
                "SELECT json_extract(json, '$.monitorSessionId') FROM events
                 WHERE json_extract(json, '$.monitorSessionId') IS NOT NULL AND json_extract(json, '$.monitorSessionId') != ''
                 ORDER BY sequence DESC LIMIT 1", [], |row| row.get(0),
            ).optional().map_err(io::Error::other)?;
            if let Some(id) = active_id.as_ref() {
                archive.execute("UPDATE capture_sessions SET status = 'investigation' WHERE status = 'active'", [])
                    .map_err(io::Error::other)?;
                archive
                    .execute(
                        "UPDATE capture_sessions SET status = 'active' WHERE id = ?1",
                        [id],
                    )
                    .map_err(io::Error::other)?;
            }
        }
        let session_id = active_id.unwrap_or_else(new_session_id);
        archive.execute(
            "UPDATE capture_sessions SET status = 'investigation' WHERE status = 'active' AND id != ?1",
            [&session_id],
        ).map_err(io::Error::other)?;
        if archive
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM capture_sessions WHERE id = ?1)",
                [&session_id],
                |row| row.get::<_, bool>(0),
            )
            .map_err(io::Error::other)?
            == false
        {
            let now = now_ms();
            let short_id: String = session_id.chars().take(8).collect();
            archive.execute("INSERT INTO capture_sessions (id,title,status,created_at_ms,updated_at_ms,event_count) VALUES (?1,?2,'active',?3,?3,0)",
                params![session_id, format!("Capture {short_id}"), now]).map_err(io::Error::other)?;
        }
        archive
            .execute(
                "UPDATE capture_sessions SET status = 'active', updated_at_ms = ?2 WHERE id = ?1",
                params![session_id, now_ms()],
            )
            .map_err(io::Error::other)?;
        state.session_id = session_id.clone();
        let (count, first, last, created): (u64, Option<u64>, Option<u64>, u64) = archive.query_row(
            "SELECT COUNT(events.sequence), MIN(events.sequence), MAX(events.sequence), capture_sessions.created_at_ms
             FROM capture_sessions LEFT JOIN events
               ON capture_sessions.id = json_extract(events.json, '$.monitorSessionId')
             WHERE capture_sessions.id = ?1
             GROUP BY capture_sessions.created_at_ms",
            [&session_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).map_err(io::Error::other)?;
        state.session_events = count;
        state.started_ms = created;
        state.events.clear();
        state.live_signal_events.clear();
        {
            let mut statement = archive
                .prepare("SELECT json FROM events WHERE json_extract(json, '$.monitorSessionId') = ?1 ORDER BY sequence DESC LIMIT ?2")
                .map_err(io::Error::other)?;
            state.events = statement
                .query_map(params![session_id, MAX_ANALYSIS_EVENTS], |row| {
                    row.get::<_, String>(0)
                })
                .map_err(io::Error::other)?
                .map(|row| {
                    row.map_err(io::Error::other)
                        .and_then(|json| serde_json::from_str(&json).map_err(io::Error::other))
                })
                .collect::<io::Result<VecDeque<Event>>>()?;
        }
        {
            let mut statement = archive
                .prepare("SELECT sensor_session_id, sensor_sequence FROM sensor_events")
                .map_err(io::Error::other)?;
            state.sensor_events = statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(io::Error::other)?
                .collect::<Result<HashSet<_>, _>>()
                .map_err(io::Error::other)?;
        }
        {
            let mut statement = archive
                .prepare("SELECT rule_key, enabled, severity FROM rule_settings")
                .map_err(io::Error::other)?;
            state.rule_settings = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        RuleOverride {
                            enabled: row.get(1)?,
                            severity: row.get(2)?,
                        },
                    ))
                })
                .map_err(io::Error::other)?
                .collect::<Result<HashMap<_, _>, _>>()
                .map_err(io::Error::other)?;
        }
        state.archive = Some(archive);
        state.archive_path = Some(archive_path.clone());
        state.archive_writer = Some(start_archive_writer(
            archive_path,
            Arc::clone(&state.writer_errors),
        )?);
        if let (Some(first), Some(last)) = (first, last) {
            state.findings = state
                .findings_in_range(first, last, &session_id)?
                .into_iter()
                .take(MAX_FINDINGS)
                .collect();
        } else {
            state.findings.clear();
        }
        state.apply_rule_settings_to_findings();
        state.rebuild_live_signal_events();
        state.reload_rule_events()?;
        state.rebuild_network_scan_windows();
        Ok(state)
    }

    fn flush_archive(&self) -> io::Result<()> {
        let Some(writer) = &self.archive_writer else {
            return Ok(());
        };
        let (done, received) = mpsc::sync_channel(0);
        writer
            .send(ArchiveWrite::Flush(done))
            .map_err(|_| io::Error::other("archive writer stopped"))?;
        received
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| io::Error::other("archive writer flush timed out"))?
            .map_err(io::Error::other)
    }

    fn record_sensor_batch(&mut self, events: Vec<Event>) -> io::Result<()> {
        let mut prepared = Vec::with_capacity(events.len());
        let mut seen_in_batch = HashSet::new();
        for mut event in events {
            let Some(sensor_session_id) = event.sensor_session_id.as_deref() else {
                continue;
            };
            let Some(sensor_sequence) = event.sensor_sequence else {
                continue;
            };
            let key = (sensor_session_id.to_owned(), sensor_sequence);
            if self.sensor_events.contains(&key) || !seen_in_batch.insert(key) {
                continue;
            }
            event.sequence = self.total_events + prepared.len() as u64 + 1;
            event.monitor_session_id = self.session_id.clone();
            event.received_at_ms = now_ms();
            prepared.push(event);
        }
        if prepared.is_empty() {
            return Ok(());
        }

        if let Some(archive) = self.archive.as_mut() {
            let writes = prepared
                .iter()
                .cloned()
                .map(ArchiveWrite::Event)
                .collect::<Vec<_>>();
            write_archive_batch(archive, &writes)?;
        }

        let accepted = prepared.len() as u64;
        self.total_events += accepted;
        self.session_events += accepted;
        for event in prepared {
            if let (Some(session), Some(sequence)) =
                (event.sensor_session_id.clone(), event.sensor_sequence)
            {
                self.sensor_events.insert((session, sequence));
            }
            self.apply_recorded_event(event);
        }
        Ok(())
    }

    fn rebuild_network_scan_windows(&mut self) {
        self.network_scan_windows.clear();
        let mut events = self
            .events
            .iter()
            .filter(|event| network_scan_candidate(event))
            .collect::<Vec<_>>();
        events.sort_by_key(|event| event.sequence);
        for event in events {
            self.network_scan_windows
                .entry(event.source.clone())
                .or_default()
                .observe(event);
        }
    }

    fn rebuild_live_signal_events(&mut self) {
        self.live_signal_events = self
            .events
            .iter()
            .filter(|event| !raw_network_flow(event))
            .take(MAX_EVENTS)
            .cloned()
            .collect();
    }

    fn reload_rule_events(&mut self) -> io::Result<()> {
        let Some(archive) = &self.archive else {
            return Ok(());
        };
        let mut query = archive
            .prepare(
                "SELECT json FROM events WHERE json_extract(json, '$.monitorSessionId') = ?1
               AND json_extract(json, '$.kind') = ?2 ORDER BY sequence DESC LIMIT ?3",
            )
            .map_err(io::Error::other)?;
        let mut read_kind = |kind: &str| {
            query
                .query_map(params![self.session_id, kind, MAX_ANALYSIS_EVENTS], |row| {
                    row.get::<_, String>(0)
                })
                .map_err(io::Error::other)?
                .map(|row| {
                    let json = row.map_err(io::Error::other)?;
                    serde_json::from_str(&json).map_err(io::Error::other)
                })
                .collect::<io::Result<VecDeque<Event>>>()
        };
        self.http_rule_events = read_kind("http")?;
        self.host_rule_events = read_kind("host")?;
        Ok(())
    }

    fn rule_events(&self, kind: &str) -> &VecDeque<Event> {
        match kind {
            "http" => &self.http_rule_events,
            "host" => &self.host_rule_events,
            _ => &self.events,
        }
    }

    fn record(&mut self, mut event: Event) {
        // shortcut: Docker Desktop probes published TCP ports at startup; ignore the first ten seconds.
        if event.kind == "connection"
            && event.source_sensor.is_none()
            && self.process_started_ms != 0
            && event.at_ms.saturating_sub(self.process_started_ms) < 10_000
        {
            return;
        }
        if let (Some(sensor_session_id), Some(sensor_sequence)) =
            (&event.sensor_session_id, event.sensor_sequence)
            && !self
                .sensor_events
                .insert((sensor_session_id.clone(), sensor_sequence))
        {
            return;
        }
        self.total_events += 1;
        self.session_events += 1;
        event.sequence = self.total_events;
        event.monitor_session_id = self.session_id.clone();
        event.received_at_ms = now_ms();
        if let Some(writer) = &self.archive_writer
            && writer.send(ArchiveWrite::Event(event.clone())).is_err()
        {
            self.archive_errors += 1;
            eprintln!("Could not queue event {} for archiving", event.sequence);
        }
        self.apply_recorded_event(event);
    }

    fn apply_recorded_event(&mut self, event: Event) {
        self.events.push_front(event.clone());
        self.events.truncate(MAX_ANALYSIS_EVENTS);
        let rule_events = match event.kind.as_str() {
            "http" => Some(&mut self.http_rule_events),
            "host" => Some(&mut self.host_rule_events),
            _ => None,
        };
        if let Some(rule_events) = rule_events {
            rule_events.push_front(event.clone());
            rule_events.truncate(MAX_ANALYSIS_EVENTS);
        }
        if !raw_network_flow(&event) {
            self.live_signal_events.push_front(event.clone());
            self.live_signal_events.truncate(MAX_EVENTS);
        }

        if event.kind == "connection" {
            let recent: Vec<_> = self
                .events
                .iter()
                .filter(|item| {
                    item.source == event.source
                        && item.kind == "connection"
                        && event.at_ms.saturating_sub(item.at_ms) <= 30_000
                })
                .collect();
            let mut ports: Vec<_> = recent.iter().map(|item| item.port).collect();
            ports.sort_unstable();
            ports.dedup();
            if ports.len() >= 4 {
                self.upsert(
                    format!("ports:{}", event.source),
                    "Possible TCP connect scan",
                    "Medium",
                    &event,
                    format!(
                        "{} distinct lab ports in 30 seconds: {ports:?}",
                        ports.len()
                    ),
                    ports.len(),
                );
            }
        } else if event.kind == "icmp" {
            if event.action.as_deref() == Some("icmp_echo_request_blocked") {
                let count = self
                    .events
                    .iter()
                    .filter(|item| {
                        item.source == event.source
                            && item.action.as_deref() == Some("icmp_echo_request_blocked")
                            && event.at_ms.saturating_sub(item.at_ms) <= 10_000
                    })
                    .count();
                if count >= 5 {
                    self.upsert(
                        format!("icmp-echo:{}", event.source),
                        "Repeated blocked ICMP echo requests",
                        "Medium",
                        &event,
                        format!("{count} echo requests dropped by Windows Firewall in 10 seconds"),
                        count,
                    );
                }
            }
        } else if event.kind == "http" {
            let recent: Vec<_> = self
                .http_rule_events
                .iter()
                .filter(|item| {
                    item.source == event.source
                        && item.kind == "http"
                        && event.at_ms.saturating_sub(item.at_ms) <= 10_000
                })
                .collect();
            let requests = recent.len();
            let probe_paths: HashSet<_> = recent
                .iter()
                .filter(|item| is_probe_path(item))
                .filter_map(|item| item.detail.split_once(' ').map(|(_, path)| path.to_owned()))
                .collect();
            let unusual_methods: HashSet<_> = recent
                .iter()
                .filter(|item| item.status == Some(405))
                .filter_map(|item| {
                    item.detail
                        .split_once(' ')
                        .map(|(method, _)| method.to_owned())
                })
                .collect();
            drop(recent);
            if requests >= 12 {
                self.upsert(
                    format!("http-burst:{}", event.source),
                    "Rapid web probing",
                    "Medium",
                    &event,
                    format!("{requests} HTTP requests in 10 seconds"),
                    requests,
                );

                if probe_paths.len() >= 6 || unusual_methods.len() >= 2 {
                    self.upsert(
                        format!("web-recon:{}", event.source),
                        "Possible web reconnaissance burst",
                        "High",
                        &event,
                        format!(
                            "{requests} requests in 10 seconds; {} distinct missing or login-gated paths; methods rejected with 405: {}",
                            probe_paths.len(),
                            if unusual_methods.is_empty() { "none".to_owned() } else { unusual_methods.into_iter().collect::<Vec<_>>().join(", ") },
                        ),
                        requests,
                    );
                }
            }

            let paths: HashSet<_> = self
                .http_rule_events
                .iter()
                .filter(|item| {
                    item.source == event.source
                        && item.kind == "http"
                        && is_probe_path(item)
                        && event.at_ms.saturating_sub(item.at_ms) <= 60_000
                })
                .filter_map(|item| item.detail.split_once(' ').map(|(_, path)| path))
                .collect();
            if paths.len() >= 6 {
                self.upsert(
                    format!("paths:{}", event.source),
                    "Possible web path enumeration",
                    "Medium",
                    &event,
                    format!(
                        "{} distinct missing or login-gated paths in 60 seconds",
                        paths.len()
                    ),
                    paths.len(),
                );
            }
        }

        if event.kind == "http" {
            self.detect_credential_stuffing(&event);
            self.detect_risky_action_after_login(&event);
            self.detect_application_exhaustion(&event);
            self.detect_csrf_validation(&event);
            self.detect_session_reuse(&event);
            self.detect_cookie_tampering(&event);
            self.detect_privilege_boundary(&event);
            self.detect_account_enumeration(&event);
            self.detect_sql_injection(&event);
            self.detect_transfer_activity(&event);
            self.detect_admin_export(&event);
        } else if event.kind == "host" {
            if event.endpoint_id.is_some() {
                self.detect_endpoint_auth(&event);
            } else {
                self.detect_host_signal(&event);
            }
        } else if event.kind == "network" {
            if raw_network_flow(&event) {
                if network_scan_candidate(&event) {
                    self.detect_network_scan(&event);
                }
                self.detect_dns_service_volume(&event);
                self.detect_alternative_protocol_volume(&event);
            } else {
                self.detect_network_service_signal(&event);
            }
        } else if event.kind == "dns" {
            self.detect_dns_activity(&event);
        }
    }

    fn detect_credential_stuffing(&mut self, event: &Event) {
        if event.action.as_deref() != Some("login_failed") {
            return;
        }
        let pair_refs: HashSet<_> = self
            .http_rule_events
            .iter()
            .filter(|item| {
                item.kind == "http"
                    && item.action.as_deref() == Some("login_failed")
                    && item.source == event.source
                    && item.sensor_session_id == event.sensor_session_id
                    && event.at_ms.saturating_sub(item.at_ms) <= 600_000
                    && event
                        .session_ref
                        .as_ref()
                        .is_none_or(|session| item.session_ref.as_ref() == Some(session))
            })
            .filter_map(|item| item.credential_pair_ref.as_deref())
            .collect();
        let usernames: HashSet<_> = self
            .http_rule_events
            .iter()
            .filter(|item| {
                item.kind == "http"
                    && item.action.as_deref() == Some("login_failed")
                    && item.source == event.source
                    && item.sensor_session_id == event.sensor_session_id
                    && event.at_ms.saturating_sub(item.at_ms) <= 600_000
                    && event
                        .session_ref
                        .as_ref()
                        .is_none_or(|session| item.session_ref.as_ref() == Some(session))
            })
            .filter_map(|item| item.actor.as_deref())
            .collect();
        if pair_refs.len() >= 8 && usernames.len() >= 5 {
            self.upsert(
                format!(
                    "credential-stuffing:{}:{}",
                    event.source,
                    event.sensor_session_id.as_deref().unwrap_or("unknown")
                ),
                "Possible credential stuffing",
                if pair_refs.len() >= 20 { "High" } else { "Medium" },
                event,
                format!(
                    "{} distinct failed credential-pair fingerprints across {} account names from one source within 10 minutes; raw passwords and password hashes were not recorded",
                    pair_refs.len(), usernames.len()
                ),
                pair_refs.len(),
            );
        }
    }

    fn detect_risky_action_after_login(&mut self, event: &Event) {
        let Some(action) = event.action.as_deref() else {
            return;
        };
        if !matches!(
            action,
            "money_transfer" | "cross_account_read" | "admin_export"
        ) {
            return;
        }
        let (Some(actor), Some(session_ref)) =
            (event.actor.as_deref(), event.session_ref.as_deref())
        else {
            return;
        };
        let success = self.http_rule_events.iter().find(|item| {
            item.kind == "http"
                && item.action.as_deref() == Some("login_success")
                && item.actor.as_deref() == Some(actor)
                && item.session_ref.as_deref() == Some(session_ref)
                && item.at_ms <= event.at_ms
                && event.at_ms.saturating_sub(item.at_ms) <= 600_000
        });
        let Some(success) = success else {
            return;
        };
        let failures: Vec<_> = self
            .http_rule_events
            .iter()
            .filter(|item| {
                item.kind == "http"
                    && item.action.as_deref() == Some("login_failed")
                    && item.source == success.source
                    && item.actor.as_deref() == Some(actor)
                    && item.at_ms <= success.at_ms
                    && success.at_ms.saturating_sub(item.at_ms) <= 600_000
            })
            .collect();
        let failed = failures.len();
        if failed < 3 {
            return;
        }

        let (action_label, new_recipient, high_value) = if action == "money_transfer" {
            let recipient = event.target.as_deref().unwrap_or("unknown");
            let seen_before = self.http_rule_events.iter().any(|item| {
                item.kind == "http"
                    && item.action.as_deref() == Some("money_transfer")
                    && item.actor.as_deref() == Some(actor)
                    && item.target.as_deref() == Some(recipient)
                    && item.sequence < event.sequence
            });
            (
                format!("transfer to {recipient}"),
                !seen_before,
                event.amount_minor.is_some_and(|amount| amount >= 500_000),
            )
        } else if action == "cross_account_read" {
            ("cross-account read".to_owned(), false, false)
        } else {
            ("admin account export".to_owned(), false, false)
        };
        let evidence_ids = std::iter::once(event.sequence)
            .chain(std::iter::once(success.sequence))
            .chain(failures.iter().map(|failure| failure.sequence))
            .take(100)
            .collect::<Vec<_>>();
        self.upsert_with_evidence(
            format!("risky-action:{session_ref}"),
            "Risky action after suspicious sign-in",
            "High",
            event,
            format!(
                "{failed} failed sign-in(s) for {actor} preceded a successful sign-in; the same session then performed {action_label} within 10 minutes"
            ),
            failed + 2,
            Some(evidence_ids.clone()),
        );
        if action == "money_transfer" && (high_value || (new_recipient && failed >= 5)) {
            self.upsert_with_evidence(
                format!("financial-theft:{session_ref}"),
                "Possible financial theft activity",
                "High",
                event,
                format!(
                    "A transfer to {action_label} followed {failed} failed sign-ins and a successful sign-in in the same session; {}. This is an investigation signal, not proof of theft",
                    if high_value { "the amount met the lab's high-value review threshold" } else { "the recipient was not observed in earlier retained transfers" }
                ),
                failed + 2,
                Some(evidence_ids),
            );
        }
    }

    fn detect_application_exhaustion(&mut self, event: &Event) {
        let recent: Vec<_> = self
            .http_rule_events
            .iter()
            .filter(|item| {
                item.kind == "http"
                    && item.source == event.source
                    && event.at_ms.saturating_sub(item.at_ms) <= 10_000
            })
            .collect();
        if recent.len() < 30 {
            return;
        }
        let server_errors = recent
            .iter()
            .filter(|item| item.status.is_some_and(|status| status >= 500))
            .count();
        let slow_transactions = recent
            .iter()
            .filter(|item| item.action.as_deref() == Some("proxy_slow_response"))
            .count();
        let mut latencies: Vec<_> = recent
            .iter()
            .filter_map(|item| item.request_duration_ms)
            .collect();
        latencies.sort_unstable();
        let p95 = latencies
            .get((latencies.len().saturating_mul(95).saturating_add(99) / 100).saturating_sub(1))
            .copied()
            .unwrap_or_default();
        if server_errors < 5 && p95 < 1_000 {
            return;
        }
        self.upsert(
            format!("application-exhaustion:{}", event.source),
            "Possible application exhaustion with service impact",
            if server_errors >= 10 || p95 >= 3_000 { "High" } else { "Medium" },
            event,
            format!(
                "{} HTTP observations in 10 seconds with {server_errors} server errors, {slow_transactions} slow proxied transactions, and p95 observed duration {p95} ms; service impact was observed, not inferred from request rate alone",
                recent.len()
            ),
            recent.len(),
        );
    }

    fn detect_network_scan(&mut self, event: &Event) {
        let (port_count, destination_count, event_count, should_update) = self
            .network_scan_windows
            .entry(event.source.clone())
            .or_default()
            .observe(event);
        if !should_update {
            return;
        }
        self.upsert(
            format!("network-scan:{}", event.source),
            "Possible network service discovery",
            "Medium",
            event,
            format!(
                "{} distinct destination ports across {} destination hosts from this source in 30 seconds",
                port_count, destination_count
            ),
            event_count,
        );
    }

    fn detect_network_service_signal(&mut self, event: &Event) {
        let (Some(action), Some(target)) =
            (event.action.as_deref(), event.destination_ip.as_deref())
        else {
            return;
        };
        let (rule, title, severity, matching_actions): (_, _, _, &[_]) = match action {
            "http_request_observed" => (
                "passive-http-paths",
                "Possible HTTP path enumeration",
                "Medium",
                &["http_request_observed"],
            ),
            "smb_negotiate_observed" => (
                "smb-discovery",
                "Possible SMB service probing",
                "Medium",
                &["smb_negotiate_observed"],
            ),
            "rpc_program_list_observed" | "rpc_program_lookup_observed" => (
                "rpc-discovery",
                "RPC service discovery requests",
                "Medium",
                &["rpc_program_list_observed", "rpc_program_lookup_observed"],
            ),
            "nfs_export_list_observed" => (
                "nfs-export-discovery",
                "NFS export list requested",
                "Info",
                &["nfs_export_list_observed"],
            ),
            "smtp_vrfy_observed" | "smtp_expn_observed" => (
                "smtp-enumeration",
                "Possible SMTP account enumeration",
                "Medium",
                &["smtp_vrfy_observed", "smtp_expn_observed"],
            ),
            _ => return,
        };
        let observed: Vec<_> = self
            .live_signal_events
            .iter()
            .filter(|item| {
                item.source == event.source
                    && item.destination_ip == event.destination_ip
                    && item.at_ms <= event.at_ms
                    && event.at_ms - item.at_ms <= 60_000
                    && (rule != "passive-http-paths" || item.port == event.port)
                    && item
                        .action
                        .as_deref()
                        .is_some_and(|action| matching_actions.contains(&action))
            })
            .collect();
        let (key, evidence) = match rule {
            "passive-http-paths" => {
                let distinct = observed
                    .iter()
                    .filter_map(|item| item.target.as_deref())
                    .filter(|path| {
                        !path.rsplit_once('.').is_some_and(|(_, ext)| {
                            matches!(
                                ext,
                                "css"
                                    | "js"
                                    | "png"
                                    | "jpg"
                                    | "jpeg"
                                    | "gif"
                                    | "svg"
                                    | "ico"
                                    | "woff"
                                    | "woff2"
                            )
                        })
                    })
                    .collect::<HashSet<_>>()
                    .len();
                if distinct < 6 {
                    return;
                }
                (
                    format!("{rule}:{}:{target}:{}", event.source, event.port),
                    format!(
                        "{distinct} distinct non-asset HTTP request paths in 60 seconds on {target}:{}.",
                        event.port
                    ),
                )
            }
            "smb-discovery" => {
                let ports: HashSet<_> = observed.iter().map(|item| item.port).collect();
                if ports.len() < 2 {
                    return;
                }
                (
                    format!("{rule}:{}:{target}", event.source),
                    format!(
                        "{} SMB negotiation requests to {target} on TCP 139 and 445 in 60 seconds",
                        observed.len()
                    ),
                )
            }
            "rpc-discovery" => {
                let lists = observed
                    .iter()
                    .filter(|item| item.action.as_deref() == Some("rpc_program_list_observed"))
                    .count();
                let lookups = observed.len() - lists;
                if lists == 0 && lookups < 6 {
                    return;
                }
                (
                    format!("{rule}:{}:{target}", event.source),
                    format!(
                        "{lists} RPC program-list requests and {lookups} program lookups to {target}:111 in 60 seconds"
                    ),
                )
            }
            "smtp-enumeration" => {
                if observed.len() < 3 {
                    return;
                }
                let verify = observed
                    .iter()
                    .filter(|item| item.action.as_deref() == Some("smtp_vrfy_observed"))
                    .count();
                let expand = observed.len() - verify;
                (
                    format!("{rule}:{}:{target}", event.source),
                    format!(
                        "{verify} VRFY and {expand} EXPN requests to the same SMTP service in 60 seconds"
                    ),
                )
            }
            _ => (
                format!("{rule}:{}:{target}", event.source),
                format!(
                    "{} NFS mount service export-list requests to {target} in 60 seconds. Responses were not collected.",
                    observed.len()
                ),
            ),
        };
        if self
            .findings
            .iter()
            .any(|finding| finding.id == key && event.at_ms.saturating_sub(finding.last_ms) < 2_000)
        {
            return;
        }
        let count = observed.len();
        let event_ids = observed
            .iter()
            .take(100)
            .map(|item| item.sequence)
            .collect();
        self.upsert_with_evidence(
            key,
            title,
            severity,
            event,
            evidence,
            count,
            Some(event_ids),
        );
    }

    fn detect_dns_service_volume(&mut self, event: &Event) {
        if event.port != 53
            || !matches!(event.protocol.as_deref(), Some("TCP" | "UDP"))
            || event.destination_ip.is_none()
        {
            return;
        }
        let destination = event.destination_ip.as_deref().unwrap_or("unknown");
        let recent: Vec<_> = self
            .events
            .iter()
            .filter(|item| {
                item.kind == "network"
                    && item.source == event.source
                    && item.destination_ip.as_deref() == Some(destination)
                    && item.port == 53
                    && event.at_ms.saturating_sub(item.at_ms) <= 10_000
            })
            .collect();
        let packets = recent
            .iter()
            .map(|item| item.packet_count.unwrap_or(1))
            .sum::<u64>();
        if packets >= 40 {
            self.upsert(
                format!("dns-service-volume:{}:{destination}", event.source),
                "High-volume DNS traffic to defended service",
                "Medium",
                event,
                format!(
                    "{packets} DNS service packets from this observed source to {destination} in 10 seconds; packet contents were not retained"
                ),
                packets.min(usize::MAX as u64) as usize,
            );
        }
    }

    fn detect_dns_activity(&mut self, event: &Event) {
        let Some(query) = event.dns_query.as_deref() else {
            return;
        };
        let recent: Vec<_> = self
            .events
            .iter()
            .filter(|item| {
                item.kind == "dns"
                    && item.source == event.source
                    && event.at_ms.saturating_sub(item.at_ms) <= 300_000
            })
            .collect();
        let labels: Vec<_> = query.trim_end_matches('.').split('.').collect();
        let high_entropy = labels
            .iter()
            .any(|label| label.len() >= 18 && shannon_entropy(label) >= 3.6);
        let unusual_types = recent
            .iter()
            .filter(|item| matches!(item.dns_type.as_deref(), Some("TXT" | "NULL")))
            .count();
        let recent_count = recent.len();
        let mut times: Vec<_> = recent
            .iter()
            .filter(|item| item.dns_query.as_deref() == Some(query))
            .map(|item| item.at_ms)
            .collect();
        times.sort_unstable();
        drop(recent);
        if high_entropy || unusual_types >= 5 {
            self.upsert(
                format!("dns-unusual:{}", event.source),
                "Unusual DNS query pattern",
                "Medium",
                event,
                format!(
                    "{} DNS query event(s) in 5 minutes; latest query label {} entropy {} and unusual TXT/NULL record count {unusual_types}; query text is bounded metadata",
                    recent_count,
                    if high_entropy { "had high" } else { "did not have high" },
                    if high_entropy { "entropy" } else { "label entropy" }
                ),
                recent_count,
            );
        }
        if times.len() >= 6 {
            let intervals: Vec<_> = times
                .windows(2)
                .map(|pair| pair[1].saturating_sub(pair[0]))
                .collect();
            let regular = intervals
                .iter()
                .filter(|interval| **interval >= 2_000 && **interval <= 120_000)
                .count();
            if regular >= 5 && regular * 4 >= intervals.len() * 3 {
                self.upsert(
                    format!("dns-beacon:{}:{}", event.source, query),
                    "Possible periodic DNS beaconing",
                    "Medium",
                    event,
                    format!("{} requests for the same DNS name showed repeated 2–120 second intervals in 5 minutes", times.len()),
                    times.len(),
                );
            }
        }
    }

    fn detect_alternative_protocol_volume(&mut self, event: &Event) {
        if event.direction.as_deref() != Some("outbound")
            || !matches!(event.protocol.as_deref(), Some("UDP" | "ICMP"))
        {
            return;
        }
        let recent: Vec<_> = self
            .events
            .iter()
            .filter(|item| {
                item.kind == "network"
                    && item.source == event.source
                    && item.direction.as_deref() == Some("outbound")
                    && item.protocol == event.protocol
                    && event.at_ms.saturating_sub(item.at_ms) <= 300_000
            })
            .collect();
        let bytes: u64 = recent.iter().filter_map(|item| item.bytes_sent).sum();
        let flow_count = recent.len();
        drop(recent);
        if bytes >= 1_048_576 {
            self.upsert(
                format!("alternative-protocol-volume:{}:{}", event.source, event.protocol.as_deref().unwrap_or("unknown")),
                "Possible high-volume transfer over an alternate protocol",
                "Medium",
                event,
                format!("{flow_count} outbound {:?} flow(s) reported {bytes} bytes in 5 minutes; metadata alone does not prove exfiltration", event.protocol),
                flow_count,
            );
        }
    }

    fn detect_csrf_validation(&mut self, event: &Event) {
        if !is_protected_csrf_failure(event) {
            return;
        }
        let count = self
            .http_rule_events
            .iter()
            .filter(|item| {
                item.source == event.source
                    && is_protected_csrf_failure(item)
                    && event.at_ms.saturating_sub(item.at_ms) <= 300_000
            })
            .count();
        if count < 3 {
            return;
        }
        self.upsert(
            format!("csrf-validation:{}", event.source),
            "Repeated CSRF validation failures",
            "Medium",
            event,
            format!(
                "{count} protected-action request(s) were rejected by CSRF validation within 5 minutes; latest request: {}; token values were not captured. Stale forms and sessions can also cause this pattern",
                event.detail
            ),
            count,
        );
    }

    fn detect_session_reuse(&mut self, event: &Event) {
        let Some(session_ref) = event.session_ref.as_deref() else {
            return;
        };
        let related: Vec<_> = self
            .http_rule_events
            .iter()
            .filter(|item| {
                item.kind == "http"
                    && item.session_ref.as_deref() == Some(session_ref)
                    && event.at_ms.saturating_sub(item.at_ms) <= 300_000
            })
            .collect();
        let sources: HashSet<_> = related.iter().map(|item| item.source.as_str()).collect();
        let agents: HashSet<_> = related
            .iter()
            .filter_map(|item| item.user_agent.as_deref().filter(|agent| !agent.is_empty()))
            .collect();
        if sources.len() < 2 && agents.len() < 2 {
            return;
        }
        self.upsert(
            format!("session-context:{session_ref}"),
            "Possible session context anomaly",
            "Medium",
            event,
            format!(
                "The same keyed session fingerprint for {} appeared from {} source addresses and {} user-agent values within 5 minutes; no cookie value was recorded",
                event.actor.as_deref().unwrap_or("unknown"),
                sources.len(), agents.len()
            ),
            related.len(),
        );
    }

    fn detect_cookie_tampering(&mut self, event: &Event) {
        if !event.cookie_anomaly && event.action.as_deref() != Some("session_cookie_tampering") {
            return;
        }
        let count = self
            .http_rule_events
            .iter()
            .filter(|item| {
                item.source == event.source
                    && (item.cookie_anomaly
                        || item.action.as_deref() == Some("session_cookie_tampering"))
                    && event.at_ms.saturating_sub(item.at_ms) <= 300_000
            })
            .count();
        self.upsert(
            format!("cookie-tamper:{}", event.source),
            "Possible session-cookie tampering",
            "Medium",
            event,
            format!("{count} request(s) carried an invalid session or unexpected privileged cookie; cookie values were withheld"),
            count,
        );
    }

    fn detect_privilege_boundary(&mut self, event: &Event) {
        let role_attempt =
            event.role_change_attempt || event.action.as_deref() == Some("role_change_attempt");
        let denials: Vec<_> = self
            .http_rule_events
            .iter()
            .filter(|item| {
                item.source == event.source
                    && item.kind == "http"
                    && item.status == Some(403)
                    && item
                        .detail
                        .split_once(' ')
                        .is_some_and(|(_, path)| path.starts_with("/admin"))
                    && event.at_ms.saturating_sub(item.at_ms) <= 60_000
            })
            .collect();
        let denied_paths: HashSet<_> = denials
            .iter()
            .filter_map(|item| item.detail.split_once(' ').map(|(_, path)| path))
            .collect();
        if !role_attempt && denials.len() < 3 && denied_paths.len() < 2 {
            return;
        }
        let role_attempts = self
            .http_rule_events
            .iter()
            .filter(|item| {
                item.source == event.source
                    && (item.role_change_attempt
                        || item.action.as_deref() == Some("role_change_attempt"))
                    && event.at_ms.saturating_sub(item.at_ms) <= 60_000
            })
            .count();
        let related_count = self
            .http_rule_events
            .iter()
            .filter(|item| {
                item.source == event.source
                    && event.at_ms.saturating_sub(item.at_ms) <= 60_000
                    && (item.role_change_attempt
                        || item.action.as_deref() == Some("role_change_attempt")
                        || (item.status == Some(403)
                            && item
                                .detail
                                .split_once(' ')
                                .is_some_and(|(_, path)| path.starts_with("/admin"))))
            })
            .count();
        self.upsert(
            format!("privilege-boundary:{}", event.source),
            "Denied privilege-boundary probe",
            "Medium",
            event,
            format!(
                "{role_attempts} privileged-role field attempt(s); {} denied admin route request(s) across {} path(s) in 60 seconds",
                denials.len(), denied_paths.len()
            ),
            related_count,
        );
    }

    fn detect_account_enumeration(&mut self, event: &Event) {
        if event.actor_role.as_deref() != Some("customer")
            || !event.detail.starts_with("GET /accounts/")
            || account_id(&event.detail).is_none()
        {
            return;
        }
        let actor = event.actor.as_deref().unwrap_or("");
        let related: Vec<_> = self
            .http_rule_events
            .iter()
            .filter(|item| {
                item.source == event.source
                    && item.kind == "http"
                    && item.actor.as_deref().unwrap_or("") == actor
                    && item.actor_role.as_deref() == Some("customer")
                    && item.detail.starts_with("GET /accounts/")
                    && account_id(&item.detail).is_some()
                    && event.at_ms.saturating_sub(item.at_ms) <= 60_000
            })
            .collect();
        let mut ids: Vec<_> = related
            .iter()
            .filter_map(|item| account_id(&item.detail))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() < 3
            || !ids
                .windows(3)
                .any(|window| window[1] == window[0] + 1 && window[2] == window[1] + 1)
        {
            return;
        }
        let displayed: Vec<_> = ids.iter().map(u64::to_string).collect();
        self.upsert(
            format!("account-enum:{}:{actor}", event.source),
            "Possible object-ID enumeration",
            "Medium",
            event,
            format!(
                "Customer {actor} requested {} distinct account IDs in 60 seconds: {}",
                ids.len(),
                displayed.join(", ")
            ),
            ids.len(),
        );
    }

    fn detect_sql_injection(&mut self, event: &Event) {
        if !event.sql_injection_signal {
            return;
        }
        let count = self
            .http_rule_events
            .iter()
            .filter(|item| {
                item.source == event.source
                    && item.sql_injection_signal
                    && event.at_ms.saturating_sub(item.at_ms) <= 600_000
            })
            .count();
        self.upsert(
            format!("sql-injection:{}", event.source),
            "Possible SQL injection probe",
            if count >= 3 { "High" } else { "Medium" },
            event,
            format!("{count} form submission(s) matched SQL injection patterns in 10 minutes; raw values were withheld"),
            count,
        );
    }

    fn detect_transfer_activity(&mut self, event: &Event) {
        let Some(actor) = event.actor.as_deref() else {
            return;
        };
        if event.action.as_deref() == Some("money_transfer") {
            let recent: Vec<_> = self
                .http_rule_events
                .iter()
                .filter(|item| {
                    item.source == event.source
                        && item.actor.as_deref() == Some(actor)
                        && item.action.as_deref() == Some("money_transfer")
                        && event.at_ms.saturating_sub(item.at_ms) <= 600_000
                })
                .collect();
            let amount_minor: u64 = recent.iter().filter_map(|item| item.amount_minor).sum();
            let amount_count = recent
                .iter()
                .filter(|item| item.amount_minor.is_some())
                .count();
            let recipients: HashSet<_> = recent
                .iter()
                .filter_map(|item| item.target.as_deref())
                .collect();
            let transfer_count = recent.len();
            let recipient_count = recipients.len();
            drop(recipients);
            drop(recent);
            if transfer_count >= 3 || amount_minor >= 500_000 || recipient_count >= 3 {
                let severity =
                    if transfer_count >= 5 || amount_minor >= 1_000_000 || recipient_count >= 4 {
                        "High"
                    } else {
                        "Medium"
                    };
                let amount_evidence = if amount_count == transfer_count {
                    format!(
                        "totaling PHP {}.{:02}",
                        amount_minor / 100,
                        amount_minor % 100
                    )
                } else if amount_count == 0 {
                    format!("amount unavailable for {transfer_count} transfer(s)")
                } else {
                    format!(
                        "known amount PHP {}.{:02} across {amount_count} transfer(s); amount unavailable for {}",
                        amount_minor / 100,
                        amount_minor % 100,
                        transfer_count - amount_count
                    )
                };
                self.upsert(
                    format!("transfers:{}:{actor}", event.source),
                    "Unusual transfer activity",
                    severity,
                    event,
                    format!(
                        "{count} successful transfer(s) {amount_evidence} to {recipient_count} recipient(s) within 10 minutes",
                        count = transfer_count,
                        amount_evidence = amount_evidence,
                        recipient_count = recipient_count
                    ),
                    transfer_count,
                );
            }
        } else if event.action.as_deref() == Some("transfer_rejected") {
            let count = self
                .http_rule_events
                .iter()
                .filter(|item| {
                    item.source == event.source
                        && item.actor.as_deref() == Some(actor)
                        && item.action.as_deref() == Some("transfer_rejected")
                        && event.at_ms.saturating_sub(item.at_ms) <= 600_000
                })
                .count();
            if count >= 3 {
                self.upsert(
                    format!("transfer-rejected:{}:{actor}", event.source),
                    "Repeated rejected transfer attempts",
                    "Medium",
                    event,
                    format!(
                        "{count} transfer attempts were rejected for {actor} within 10 minutes"
                    ),
                    count,
                );
            }
        }
    }

    fn detect_admin_export(&mut self, event: &Event) {
        let actor = event.actor.as_deref().unwrap_or("unknown");
        if event.action.as_deref() == Some("admin_export") {
            let recent: Vec<_> = self
                .http_rule_events
                .iter()
                .filter(|item| {
                    item.source == event.source
                        && item.actor.as_deref().unwrap_or("unknown") == actor
                        && item.action.as_deref() == Some("admin_export")
                        && event.at_ms.saturating_sub(item.at_ms) <= 600_000
                })
                .collect();
            let rows: u32 = recent.iter().filter_map(|item| item.record_count).sum();
            let export_count = recent.len();
            let known_export_count = recent
                .iter()
                .filter(|item| item.record_count.is_some())
                .count();
            drop(recent);
            if export_count >= 2 || rows >= 50 {
                self.upsert(
                    format!("admin-export:{}:{actor}", event.source),
                    "Repeated or bulk account export",
                    if export_count >= 3 || rows >= 100 { "High" } else { "Medium" },
                    event,
                    if known_export_count == export_count {
                        format!("{export_count} successful account export(s), {rows} account row(s), in 10 minutes")
                    } else {
                        format!("{export_count} successful account export(s); row count unavailable for {} export(s), {rows} known row(s), in 10 minutes", export_count - known_export_count)
                    },
                    export_count,
                );
            }
        } else if event.detail == "POST /admin/export" && event.status == Some(403) {
            let count = self
                .http_rule_events
                .iter()
                .filter(|item| {
                    item.source == event.source
                        && item.detail == "POST /admin/export"
                        && item.status == Some(403)
                        && event.at_ms.saturating_sub(item.at_ms) <= 600_000
                })
                .count();
            self.upsert(
                format!("admin-export-denied:{}:{actor}", event.source),
                "Denied admin export attempt",
                "Medium",
                event,
                format!(
                    "{count} request(s) to export customer accounts were denied within 10 minutes"
                ),
                count,
            );
        }
    }

    fn detect_endpoint_auth(&mut self, event: &Event) {
        let (Some(endpoint), Some(account), Some("ssh_login_succeeded")) = (
            event.endpoint_id.as_deref(),
            event.actor.as_deref(),
            event.action.as_deref(),
        ) else {
            return;
        };
        let failures: Vec<_> = self
            .host_rule_events
            .iter()
            .filter(|item| {
                item.sequence < event.sequence
                    && item.endpoint_id.as_deref() == Some(endpoint)
                    && item.actor.as_deref() == Some(account)
                    && item.source == event.source
                    && item.at_ms <= event.at_ms
                    && event.at_ms - item.at_ms <= 600_000
            })
            .take_while(|item| item.action.as_deref() == Some("ssh_login_failed"))
            .map(|item| item.sequence)
            .collect();
        if failures.len() < 5 {
            return;
        }
        let count = failures.len();
        let ids = std::iter::once(event.sequence)
            .chain(failures.into_iter().take(99))
            .collect();
        self.upsert_with_evidence(
            format!("ssh-followup:{endpoint}:{account}:{}", event.source),
            "SSH sign-in after repeated failures", "Medium", event,
            format!("{endpoint} reported a successful SSH sign-in for {account} after {count} failed attempts from the same client in 10 minutes. Verify against the endpoint or network evidence."),
            count + 1, Some(ids),
        );
    }

    fn detect_host_signal(&mut self, event: &Event) {
        let Some(signal) = event.action.as_deref() else {
            return;
        };
        let (id, title, severity) = match signal {
            "atomic_test_execution" => (
                format!(
                    "host-atomic:{}:{}",
                    event.source,
                    event.target.as_deref().unwrap_or("unknown")
                ),
                "Atomic Red Team test execution observed",
                "Info",
            ),
            "powershell_defense_evasion" => (
                format!("host-defense:{}:{signal}", event.source),
                "Possible Defender configuration weakening",
                "High",
            ),
            "powershell_log_clear" | "windows_log_cleared" => (
                format!("host-defense:{}:{signal}", event.source),
                "Windows event log clearing observed",
                "High",
            ),
            "windows_eventlog_disabled" => (
                format!("host-defense:{}:{signal}", event.source),
                "Windows Event Log configuration changed",
                "High",
            ),
            "windows_account_created" => (
                format!("host-powershell:{}:{signal}", event.source),
                "Windows account created",
                "Medium",
            ),
            "windows_privileged_group_member_added" => (
                format!("host-powershell:{}:{signal}", event.source),
                "Windows group membership changed",
                "High",
            ),
            "windows_scheduled_task_created" => (
                format!("host-powershell:{}:{signal}", event.source),
                "Windows scheduled task created",
                "Medium",
            ),
            _ => (
                format!("host-powershell:{}:{signal}", event.source),
                "Suspicious PowerShell behavior",
                "Medium",
            ),
        };
        let mut seen_task_events: Vec<(String, String, u64)> = Vec::new();
        let count =
            self.host_rule_events
                .iter()
                .filter(|item| {
                    if item.kind != "host"
                        || item.source != event.source
                        || item.action.as_deref() != Some(signal)
                        || event.at_ms.saturating_sub(item.at_ms) > 600_000
                    {
                        return false;
                    }
                    if signal == "windows_scheduled_task_created" {
                        if let (Some(target), Some(channel)) =
                            (item.target.as_ref(), item.host_channel.as_ref())
                        {
                            let duplicate = seen_task_events.iter().any(
                                |(seen_channel, seen_target, seen_at)| {
                                    seen_channel != channel
                                        && seen_target == target
                                        && seen_at.abs_diff(item.at_ms) <= 10_000
                                },
                            );
                            if duplicate {
                                return false;
                            }
                            seen_task_events.push((channel.clone(), target.clone(), item.at_ms));
                        }
                    }
                    true
                })
                .count();
        let target_context = event
            .target
            .as_deref()
            .map(|target| {
                let is_technique = target.strip_prefix('T').is_some_and(|suffix| {
                    let mut parts = suffix.split('.');
                    parts.next().is_some_and(|part| {
                        part.len() >= 4 && part.bytes().all(|byte| byte.is_ascii_digit())
                    }) && parts.all(|part| {
                        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                    })
                });
                if is_technique {
                    format!("; ATT&CK technique {target}")
                } else {
                    format!("; target {target}")
                }
            })
            .unwrap_or_default();
        self.upsert(
            id,
            title,
            severity,
            event,
            format!(
                "{count} matching Windows event signal(s) in 10 minutes on {}; record and command contents were withheld{}",
                event.host_channel.as_deref().unwrap_or("an approved host channel"),
                target_context
            ),
            count,
        );
    }

    fn fingerprint(&mut self, event: &Event, reason: &str) {
        self.upsert(
            format!("fingerprint:{}", event.source),
            "Possible web fingerprinting",
            "Info",
            event,
            reason.to_owned(),
            1,
        );
    }

    fn upsert(
        &mut self,
        id: String,
        title: &'static str,
        severity: &'static str,
        event: &Event,
        evidence: String,
        count: usize,
    ) {
        self.upsert_with_evidence(id, title, severity, event, evidence, count, None);
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_with_evidence(
        &mut self,
        id: String,
        title: &'static str,
        severity: &'static str,
        event: &Event,
        evidence: String,
        count: usize,
        event_ids: Option<Vec<u64>>,
    ) {
        let configured = self.rule_settings.get(rule_key(&id)).cloned();
        if configured.as_ref().is_some_and(|setting| !setting.enabled) {
            return;
        }
        let effective_severity = configured
            .as_ref()
            .map(|setting| setting.severity.as_str())
            .unwrap_or(severity);
        let (technique, technique_name) = if id.starts_with("host-atomic:") {
            (
                event.target.as_deref().unwrap_or(""),
                "Atomic Red Team test",
            )
        } else if event.kind == "host" && event.endpoint_id.is_none() {
            host_finding_mapping(event.action.as_deref().unwrap_or_default())
        } else {
            finding_mapping(&id)
        };
        let event_ids = event_ids.unwrap_or_else(|| self.related_event_ids(&id, event));
        let first_ms = event_ids
            .last()
            .and_then(|sequence| {
                self.rule_events(&event.kind)
                    .iter()
                    .find(|item| item.sequence == *sequence)
                    .or_else(|| {
                        self.live_signal_events
                            .iter()
                            .find(|item| item.sequence == *sequence)
                    })
                    .map(|item| item.at_ms)
            })
            .unwrap_or(event.at_ms);
        if let Some(index) = self.findings.iter().position(|item| item.id == id) {
            let mut finding = self.findings.remove(index).expect("finding exists");
            if configured.is_some()
                || effective_severity == "High"
                || (effective_severity == "Medium" && finding.severity == "Info")
            {
                finding.severity = effective_severity.to_owned();
            }
            finding.last_ms = event.at_ms;
            finding.evidence = evidence;
            finding.count = count;
            finding.event_ids = event_ids;
            finding.technique = technique.to_owned();
            finding.technique_name = technique_name.to_owned();
            self.findings.push_front(finding);
        } else {
            self.findings.push_front(Finding {
                id,
                title: title.to_owned(),
                severity: effective_severity.to_owned(),
                source: event.source.clone(),
                evidence,
                first_ms,
                last_ms: event.at_ms,
                count,
                event_ids,
                technique: technique.to_owned(),
                technique_name: technique_name.to_owned(),
                triage_status: default_triage_status(),
                assignee: String::new(),
                analyst_note: String::new(),
                triage_updated_ms: None,
            });
            self.findings.truncate(MAX_FINDINGS);
        }
        if let (Some(writer), Some(finding)) = (&self.archive_writer, self.findings.front()) {
            if writer
                .send(ArchiveWrite::Finding {
                    sequence: event.sequence,
                    finding: finding.clone(),
                    session_id: self.session_id.clone(),
                })
                .is_err()
            {
                self.archive_errors += 1;
                eprintln!(
                    "Could not queue finding for event {} for archiving",
                    event.sequence
                );
            }
        }
    }

    fn related_event_ids(&self, id: &str, event: &Event) -> Vec<u64> {
        let window = if id.starts_with("bank-") {
            600_000
        } else if id.starts_with("risky-action:") || id.starts_with("financial-theft:") {
            1_200_000
        } else if id.starts_with("csrf-validation:") {
            300_000
        } else if id.starts_with("paths:")
            || id.starts_with("account-enum:")
            || id.starts_with("privilege-boundary:")
        {
            60_000
        } else if id.starts_with("transfers:")
            || id.starts_with("transfer-rejected:")
            || id.starts_with("admin-export:")
            || id.starts_with("admin-export-denied:")
            || id.starts_with("credential-stuffing:")
            || id.starts_with("application-exhaustion:")
            || id.starts_with("alternative-protocol-volume:")
            || id.starts_with("sql-injection:")
            || id.starts_with("host-")
            || id.starts_with("dns-unusual:")
            || id.starts_with("dns-beacon:")
            || id.starts_with("dns-service-volume:")
        {
            600_000
        } else if id.starts_with("session-context:") || id.starts_with("cookie-tamper:") {
            300_000
        } else if id.starts_with("ports:") || id.starts_with("network-scan:") {
            30_000
        } else {
            10_000
        };
        self.rule_events(&event.kind)
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                let same_session = id.starts_with("session-context:")
                    || id.starts_with("risky-action:")
                    || id.starts_with("financial-theft:");
                if (!same_session && item.source != event.source)
                    || event.at_ms.saturating_sub(item.at_ms) > window
                {
                    return false;
                }
                if id.starts_with("session-context:") {
                    item.session_ref.is_some() && item.session_ref == event.session_ref
                } else if id.starts_with("risky-action:") || id.starts_with("financial-theft:") {
                    (item.session_ref == event.session_ref
                        && (item.action.as_deref() == Some("login_success")
                            || item.sequence == event.sequence))
                        || (item.source == event.source
                            && item.actor == event.actor
                            && item.action.as_deref() == Some("login_failed"))
                } else if id.starts_with("cookie-tamper:") {
                    item.cookie_anomaly
                        || item.action.as_deref() == Some("session_cookie_tampering")
                } else if id.starts_with("csrf-validation:") {
                    is_protected_csrf_failure(item)
                } else if id.starts_with("privilege-boundary:") {
                    item.role_change_attempt
                        || item.action.as_deref() == Some("role_change_attempt")
                        || (item.status == Some(403)
                            && item
                                .detail
                                .split_once(' ')
                                .is_some_and(|(_, path)| path.starts_with("/admin")))
                } else if id.starts_with("account-enum:") {
                    item.kind == "http"
                        && item.actor == event.actor
                        && item.actor_role.as_deref() == Some("customer")
                        && item.detail.starts_with("GET /accounts/")
                        && account_id(&item.detail).is_some()
                } else if id.starts_with("ports:") {
                    item.kind == "connection"
                } else if id.starts_with("icmp-echo:") {
                    item.action.as_deref() == Some("icmp_echo_request_blocked")
                } else if id.starts_with("paths:") {
                    is_probe_path(item)
                } else if id.starts_with("bank-login:") {
                    item.detail == "POST /login" && item.status == Some(401)
                } else if id.starts_with("bank-followup:") {
                    item.detail == "POST /login" && matches!(item.status, Some(401 | 302))
                } else if id.starts_with("bank-access:") {
                    item.action.as_deref() == Some("cross_account_read")
                        && item.actor == event.actor
                        && item.target == event.target
                } else if id.starts_with("sql-injection:") {
                    item.sql_injection_signal
                } else if id.starts_with("transfers:") {
                    item.action.as_deref() == Some("money_transfer") && item.actor == event.actor
                } else if id.starts_with("transfer-rejected:") {
                    item.action.as_deref() == Some("transfer_rejected") && item.actor == event.actor
                } else if id.starts_with("admin-export:") {
                    item.action.as_deref() == Some("admin_export") && item.actor == event.actor
                } else if id.starts_with("admin-export-denied:") {
                    item.detail == "POST /admin/export" && item.status == Some(403)
                } else if id.starts_with("host-") {
                    item.kind == "host" && item.action == event.action
                } else if id.starts_with("credential-stuffing:") {
                    item.action.as_deref() == Some("login_failed")
                        && item.credential_pair_ref.is_some()
                        && item.sensor_session_id == event.sensor_session_id
                } else if id.starts_with("application-exhaustion:") {
                    item.kind == "http"
                } else if id.starts_with("network-scan:") {
                    network_scan_candidate(item)
                } else if id.starts_with("dns-service-volume:") {
                    item.kind == "network"
                        && item.source == event.source
                        && item.destination_ip == event.destination_ip
                        && item.port == 53
                } else if id.starts_with("dns-unusual:") || id.starts_with("dns-beacon:") {
                    item.kind == "dns"
                        && (id.starts_with("dns-unusual:") || item.dns_query == event.dns_query)
                } else if id.starts_with("alternative-protocol-volume:") {
                    item.kind == "network"
                        && item.protocol == event.protocol
                        && item.direction.as_deref() == Some("outbound")
                } else if id.starts_with("fingerprint:") {
                    item.at_ms == event.at_ms && item.detail == event.detail
                } else {
                    item.kind == "http"
                }
            })
            .take(100)
            .map(|(_, item)| item.sequence)
            .collect()
    }

    fn live_event_window(&self) -> (Vec<Event>, usize) {
        let network_count = self
            .events
            .iter()
            .filter(|event| raw_network_flow(event))
            .count();
        let other_count = self.live_signal_events.len();
        let mut network_limit = network_count.min(MAX_LIVE_NETWORK_EVENTS);
        let mut other_limit = other_count.min(MAX_EVENTS - MAX_LIVE_NETWORK_EVENTS);

        let mut remaining = MAX_EVENTS - network_limit - other_limit;
        let additional_other = (other_count - other_limit).min(remaining);
        other_limit += additional_other;
        remaining -= additional_other;
        network_limit += (network_count - network_limit).min(remaining);

        let network_events = self
            .events
            .iter()
            .filter(|event| raw_network_flow(event))
            .take(network_limit)
            .cloned();
        let other_events = self.live_signal_events.iter().take(other_limit).cloned();
        let mut events = network_events.chain(other_events).collect::<Vec<_>>();
        events.sort_unstable_by_key(|event| std::cmp::Reverse(event.sequence));

        (events, network_count - network_limit)
    }

    fn snapshot(&self, stats: ArchiveStats) -> Snapshot {
        let (events, network_events_omitted) = self.live_event_window();
        let first_sequence = events.last().map(|event| event.sequence);
        let last_sequence = events.first().map(|event| event.sequence);
        Snapshot {
            events,
            event_sequences: None,
            findings: self.findings.iter().cloned().collect(),
            total_events: self.session_events,
            session_id: self.session_id.clone(),
            started_ms: self.started_ms,
            monitor_started_ms: self.process_started_ms,
            server_time_ms: now_ms(),
            first_sequence,
            last_sequence,
            events_outside_retention: self
                .session_events
                .saturating_sub(self.events.len().min(MAX_EVENTS) as u64),
            sensor_sequence_gaps: self.confirmed_sensor_gaps(now_ms()),
            target_url: std::env::var("LAB_TARGET_URL").unwrap_or_else(|_| {
                format!(
                    "http://{}:8080/",
                    std::env::var("LAB_BIND_IP").unwrap_or_else(|_| "localhost".to_owned())
                )
            }),
            persistence_enabled: self.archive.is_some(),
            archived_events: stats.events,
            archived_finding_updates: stats.finding_updates,
            archive_first_sequence: stats.first_sequence,
            archive_errors: self.archive_errors + self.writer_errors.load(Ordering::Relaxed),
            archive_bytes: stats.bytes,
            analysis_window_events: self.events.len(),
            network_events_omitted,
            capture_degraded: self.capture_degraded(),
            sensor_heartbeats: self.sensor_heartbeats.values().cloned().collect(),
        }
    }

    fn capture_degraded(&self) -> bool {
        std::env::var_os("AUTHLENS_EXPECT_SENSORS").is_some()
            && ["vmnet8", "windows-events"].iter().any(|sensor| {
                self.sensor_heartbeats.get(*sensor).is_none_or(|heartbeat| {
                    now_ms().saturating_sub(heartbeat.received_ms) > 60_000
                        || heartbeat.read_errors.unwrap_or_default() > 0
                        || heartbeat
                            .oldest_queued_ms
                            .is_some_and(|oldest| now_ms().saturating_sub(oldest) > 60_000)
                })
            })
    }

    fn event_page(&self, query: EventPageQuery) -> io::Result<EventPage> {
        self.flush_archive()?;
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let limit = query.limit.unwrap_or(100).clamp(1, 200);
        let flow_address = query.flow_address.map(|address| address.to_string());
        let session_id = if query.all_sessions {
            None
        } else {
            Some(query.session_id.unwrap_or_else(|| self.session_id.clone()))
        };
        let text = query.query.filter(|value| !value.trim().is_empty());
        let sql = if session_id.is_some()
            && query.source.is_none()
            && query.kind.is_none()
            && query.destination.is_none()
            && query.endpoint_id.is_none()
            && flow_address.is_none()
            && query.from_ms.is_none()
            && query.to_ms.is_none()
            && text.is_none()
        {
            "SELECT json FROM events WHERE sequence < ?1 AND sequence >= ?2
             AND json_extract(json, '$.monitorSessionId') = ?3
             AND ?11 IS NULL AND ?12 IS NULL ORDER BY sequence DESC LIMIT ?10"
        } else {
            "SELECT json FROM events WHERE sequence < ?1 AND sequence >= ?2
            AND (?3 IS NULL OR json_extract(json, '$.monitorSessionId') = ?3)
            AND (?4 IS NULL OR json_extract(json, '$.source') = ?4)
            AND (?5 IS NULL OR json_extract(json, '$.kind') = ?5
                 OR (?5 = 'http' AND json_extract(json, '$.action') IN
                    ('http_request_observed', 'http_response_observed')))
            AND (?6 IS NULL OR json_extract(json, '$.destinationIp') = ?6)
            AND (?7 IS NULL OR json_extract(json, '$.atMs') >= ?7)
            AND (?8 IS NULL OR json_extract(json, '$.atMs') <= ?8)
            AND (?11 IS NULL OR json_extract(json, '$.endpointId') = ?11)
            AND (?12 IS NULL OR (json_extract(json, '$.kind') IN ('network', 'connection', 'dns', 'icmp')
                     AND (json_extract(json, '$.source') = ?12 OR json_extract(json, '$.destinationIp') = ?12)))
            AND (?9 IS NULL OR (
                instr(lower(coalesce(json_extract(json, '$.detail'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.action'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.actor'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.actorRole'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.target'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.outcome'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.reason'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.source'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.destinationIp'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.protocol'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.sourceSensor'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.userAgent'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.dnsQuery'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.hostChannel'), '')), lower(?9)) > 0 OR
                instr(lower(coalesce(json_extract(json, '$.sessionRef'), '')), lower(?9)) > 0
            ))
            ORDER BY sequence DESC LIMIT ?10"
        };
        let mut statement = archive.prepare(sql).map_err(io::Error::other)?;
        let rows = statement
            .query_map(
                params![
                    query.before.unwrap_or(i64::MAX as u64).min(i64::MAX as u64),
                    query.after.unwrap_or(1),
                    session_id,
                    query.source,
                    query.kind,
                    query.destination,
                    query.from_ms,
                    query.to_ms,
                    text,
                    limit + 1,
                    query.endpoint_id,
                    flow_address,
                ],
                |row| row.get::<_, String>(0),
            )
            .map_err(io::Error::other)?;
        let mut events = Vec::new();
        for row in rows {
            events.push(
                serde_json::from_str(&row.map_err(io::Error::other)?).map_err(io::Error::other)?,
            );
        }
        let has_more = events.len() > limit;
        events.truncate(limit);
        Ok(EventPage { events, has_more })
    }

    fn events_by_sequence(&self, session_id: &str, event_ids: &[u64]) -> io::Result<Vec<Event>> {
        self.flush_archive()?;
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let mut statement = archive
            .prepare(
                "SELECT json FROM events WHERE sequence = ?1
                 AND json_extract(json, '$.monitorSessionId') = ?2",
            )
            .map_err(io::Error::other)?;
        let mut seen = HashSet::new();
        let mut events = Vec::with_capacity(event_ids.len());
        for sequence in event_ids {
            if !seen.insert(*sequence) {
                continue;
            }
            let json: Option<String> = statement
                .query_row(params![sequence, session_id], |row| row.get(0))
                .optional()
                .map_err(io::Error::other)?;
            if let Some(json) = json {
                events.push(serde_json::from_str(&json).map_err(io::Error::other)?);
            }
        }
        Ok(events)
    }

    fn hunts(&self) -> io::Result<Vec<Hunt>> {
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let mut statement = archive
            .prepare(
                "SELECT h.id,h.title,h.hypothesis,h.filters_json,h.created_at_ms,h.updated_at_ms,
                    coalesce(r.assessment,'unreviewed'),coalesce(r.conclusion,''),r.reviewed_at_ms
             FROM hunts h LEFT JOIN hunt_reviews r ON r.hunt_id=h.id ORDER BY h.updated_at_ms DESC",
            )
            .map_err(io::Error::other)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, u64>(4)?,
                    row.get::<_, u64>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, Option<u64>>(8)?,
                ))
            })
            .map_err(io::Error::other)?;
        let mut hunts = Vec::new();
        for row in rows {
            let (
                id,
                title,
                hypothesis,
                filters_json,
                created_at_ms,
                updated_at_ms,
                assessment,
                conclusion,
                reviewed_at_ms,
            ) = row.map_err(io::Error::other)?;
            hunts.push(Hunt {
                id,
                title,
                hypothesis,
                filters: serde_json::from_str(&filters_json).map_err(io::Error::other)?,
                created_at_ms,
                updated_at_ms,
                assessment,
                conclusion,
                reviewed_at_ms,
            });
        }
        Ok(hunts)
    }

    fn save_hunt(&mut self, id: Option<&str>, input: SaveHunt) -> io::Result<Hunt> {
        let title = input.title.trim();
        let hypothesis = input.hypothesis.trim();
        let filters = &input.filters;
        if title.is_empty()
            || title.len() > 120
            || hypothesis.is_empty()
            || hypothesis.len() > 1000
            || filters.query.len() > 200
            || filters.source.len() > 64
            || filters.destination.len() > 64
            || !matches!(
                filters.kind.as_str(),
                "all" | "http" | "connection" | "network" | "dns" | "icmp" | "host"
            )
            || matches!((filters.from_ms, filters.to_ms), (Some(from), Some(to)) if from > to)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid hunt fields",
            ));
        }
        let filters_json = serde_json::to_string(filters).map_err(io::Error::other)?;
        let now = now_ms();
        let reset_review = if let Some(existing_id) = id {
            let existing = self
                .hunts()?
                .into_iter()
                .find(|hunt| hunt.id == existing_id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "hunt not found"))?;
            existing.hypothesis != hypothesis || existing.filters != *filters
        } else {
            false
        };
        let id = id.map(str::to_owned).unwrap_or_else(new_session_id);
        if id.len() > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid hunt ID",
            ));
        }
        let archive = self
            .archive
            .as_mut()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        if archive
            .execute(
                "INSERT INTO hunts (id,title,hypothesis,filters_json,created_at_ms,updated_at_ms)
             VALUES (?1,?2,?3,?4,?5,?5)
             ON CONFLICT(id) DO UPDATE SET title=excluded.title,hypothesis=excluded.hypothesis,
               filters_json=excluded.filters_json,updated_at_ms=excluded.updated_at_ms",
                params![id, title, hypothesis, filters_json, now],
            )
            .map_err(io::Error::other)?
            == 0
        {
            return Err(io::Error::other("hunt was not saved"));
        }
        if reset_review {
            archive
                .execute("DELETE FROM hunt_reviews WHERE hunt_id=?1", [&id])
                .map_err(io::Error::other)?;
        }
        self.hunts()?
            .into_iter()
            .find(|hunt| hunt.id == id)
            .ok_or_else(|| io::Error::other("saved hunt not found"))
    }

    fn delete_hunt(&mut self, id: &str) -> io::Result<()> {
        let archive = self
            .archive
            .as_mut()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let transaction = archive.transaction().map_err(io::Error::other)?;
        transaction
            .execute("DELETE FROM hunt_bookmarks WHERE hunt_id=?1", [id])
            .map_err(io::Error::other)?;
        transaction
            .execute("DELETE FROM hunt_reviews WHERE hunt_id=?1", [id])
            .map_err(io::Error::other)?;
        if transaction
            .execute("DELETE FROM hunts WHERE id=?1", [id])
            .map_err(io::Error::other)?
            == 0
        {
            return Err(io::Error::new(io::ErrorKind::NotFound, "hunt not found"));
        }
        transaction.commit().map_err(io::Error::other)
    }

    fn update_hunt_review(&mut self, id: &str, input: UpdateHuntReview) -> io::Result<Hunt> {
        if !matches!(
            input.assessment.as_str(),
            "unreviewed" | "supported" | "not_supported" | "inconclusive"
        ) || input.conclusion.len() > 4000
            || (input.assessment != "unreviewed" && input.conclusion.trim().is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid hunt assessment or conclusion",
            ));
        }
        let archive = self
            .archive
            .as_mut()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let exists: bool = archive
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM hunts WHERE id=?1)",
                [id],
                |row| row.get(0),
            )
            .map_err(io::Error::other)?;
        if !exists {
            return Err(io::Error::new(io::ErrorKind::NotFound, "hunt not found"));
        }
        if input.assessment == "supported" {
            let bookmarks: u64 = archive
                .query_row(
                    "SELECT COUNT(*) FROM hunt_bookmarks WHERE hunt_id=?1",
                    [id],
                    |row| row.get(0),
                )
                .map_err(io::Error::other)?;
            if bookmarks == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Bookmark supporting evidence before marking the hypothesis supported",
                ));
            }
        }
        archive.execute(
            "INSERT INTO hunt_reviews (hunt_id,assessment,conclusion,reviewed_at_ms) VALUES (?1,?2,?3,?4)
             ON CONFLICT(hunt_id) DO UPDATE SET assessment=excluded.assessment,
               conclusion=excluded.conclusion,reviewed_at_ms=excluded.reviewed_at_ms",
            params![id, input.assessment, input.conclusion.trim(), now_ms()],
        ).map_err(io::Error::other)?;
        self.hunts()?
            .into_iter()
            .find(|hunt| hunt.id == id)
            .ok_or_else(|| io::Error::other("reviewed hunt not found"))
    }

    fn hunt_bookmarks(&self, hunt_id: &str) -> io::Result<Vec<HuntBookmark>> {
        self.flush_archive()?;
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let exists: bool = archive
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM hunts WHERE id=?1)",
                [hunt_id],
                |row| row.get(0),
            )
            .map_err(io::Error::other)?;
        if !exists {
            return Err(io::Error::new(io::ErrorKind::NotFound, "hunt not found"));
        }
        let mut statement = archive
            .prepare(
                "SELECT b.sequence,b.session_id,b.note,b.created_at_ms,e.json FROM hunt_bookmarks b
             JOIN events e ON e.sequence=b.sequence WHERE b.hunt_id=?1 ORDER BY b.sequence DESC",
            )
            .map_err(io::Error::other)?;
        let rows = statement
            .query_map([hunt_id], |row| {
                Ok((
                    row.get::<_, u64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, u64>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .map_err(io::Error::other)?;
        let mut bookmarks = Vec::new();
        for row in rows {
            let (sequence, session_id, note, created_at_ms, event_json) =
                row.map_err(io::Error::other)?;
            bookmarks.push(HuntBookmark {
                sequence,
                session_id,
                note,
                created_at_ms,
                event: serde_json::from_str(&event_json).map_err(io::Error::other)?,
            });
        }
        Ok(bookmarks)
    }

    fn save_hunt_bookmark(
        &mut self,
        hunt_id: &str,
        input: SaveBookmark,
    ) -> io::Result<HuntBookmark> {
        if input.sequence == 0
            || input.session_id.is_empty()
            || input.session_id.len() > 128
            || input.note.len() > 2000
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid bookmark",
            ));
        }
        self.flush_archive()?;
        let archive = self
            .archive
            .as_mut()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let exists: bool = archive
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM hunts WHERE id=?1)",
                [hunt_id],
                |row| row.get(0),
            )
            .map_err(io::Error::other)?;
        if !exists {
            return Err(io::Error::new(io::ErrorKind::NotFound, "hunt not found"));
        }
        let event_json: Option<String> = archive.query_row(
            "SELECT json FROM events WHERE sequence=?1 AND json_extract(json,'$.monitorSessionId')=?2",
            params![input.sequence, input.session_id], |row| row.get(0)
        ).optional().map_err(io::Error::other)?;
        let event_json =
            event_json.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "event not found"))?;
        archive.execute(
            "INSERT INTO hunt_bookmarks (hunt_id,sequence,session_id,note,created_at_ms) VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(hunt_id,sequence) DO UPDATE SET note=excluded.note",
            params![hunt_id, input.sequence, input.session_id, input.note.trim(), now_ms()]
        ).map_err(io::Error::other)?;
        let created_at_ms: u64 = archive
            .query_row(
                "SELECT created_at_ms FROM hunt_bookmarks WHERE hunt_id=?1 AND sequence=?2",
                params![hunt_id, input.sequence],
                |row| row.get(0),
            )
            .map_err(io::Error::other)?;
        Ok(HuntBookmark {
            sequence: input.sequence,
            session_id: input.session_id,
            note: input.note.trim().to_owned(),
            created_at_ms,
            event: serde_json::from_str(&event_json).map_err(io::Error::other)?,
        })
    }

    fn delete_hunt_bookmark(&mut self, hunt_id: &str, sequence: u64) -> io::Result<()> {
        let archive = self
            .archive
            .as_mut()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        if archive
            .execute(
                "DELETE FROM hunt_bookmarks WHERE hunt_id=?1 AND sequence=?2",
                params![hunt_id, sequence],
            )
            .map_err(io::Error::other)?
            == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "bookmark not found",
            ));
        }
        archive
            .execute(
                "UPDATE hunt_reviews SET assessment='unreviewed', reviewed_at_ms=?2
             WHERE hunt_id=?1 AND assessment='supported'
               AND NOT EXISTS(SELECT 1 FROM hunt_bookmarks WHERE hunt_id=?1)",
                params![hunt_id, now_ms()],
            )
            .map_err(io::Error::other)?;
        Ok(())
    }

    fn findings_in_range(
        &self,
        start: u64,
        end: u64,
        session_id: &str,
    ) -> io::Result<Vec<Finding>> {
        self.flush_archive()?;
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let mut statement = archive.prepare("SELECT json FROM finding_history WHERE sequence >= ?1 AND sequence <= ?2 AND session_id=?3 ORDER BY sequence DESC").map_err(io::Error::other)?;
        let rows = statement
            .query_map(params![start, end, session_id], |row| {
                row.get::<_, String>(0)
            })
            .map_err(io::Error::other)?;
        let mut seen = HashSet::new();
        let mut findings = Vec::new();
        for row in rows {
            let finding: Finding =
                serde_json::from_str(&row.map_err(io::Error::other)?).map_err(io::Error::other)?;
            if seen.insert(finding.id.clone()) {
                findings.push(finding);
            }
        }
        Ok(findings)
    }

    fn update_finding(&mut self, id: &str, input: UpdateFinding) -> io::Result<Finding> {
        if ![
            "new",
            "acknowledged",
            "investigating",
            "resolved",
            "false_positive",
        ]
        .contains(&input.triage_status.as_str())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid finding triage status",
            ));
        }
        if input.assignee.trim().len() > 80 || input.analyst_note.len() > 5_000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "finding owner or note exceeds its limit",
            ));
        }
        self.flush_archive()?;
        let finding = self
            .findings
            .iter_mut()
            .find(|finding| finding.id == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "finding not found"))?;
        finding.triage_status = input.triage_status;
        finding.assignee = input.assignee.trim().to_owned();
        finding.analyst_note = input.analyst_note;
        finding.triage_updated_ms = Some(now_ms());
        let updated = finding.clone();
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        archive
            .execute(
                "UPDATE finding_history SET json=?3 WHERE session_id=?1 AND id=?2",
                params![
                    self.session_id,
                    id,
                    serde_json::to_string(&updated).map_err(io::Error::other)?
                ],
            )
            .map_err(io::Error::other)?;
        Ok(updated)
    }

    fn apply_rule_settings_to_findings(&mut self) {
        let settings = self.rule_settings.clone();
        self.findings.retain(|finding| {
            settings
                .get(rule_key(&finding.id))
                .is_none_or(|setting| setting.enabled)
        });
        for finding in &mut self.findings {
            if let Some(setting) = settings.get(rule_key(&finding.id)) {
                finding.severity.clone_from(&setting.severity);
            }
        }
    }

    fn rules(&self) -> Vec<RuleSetting> {
        RULE_CATALOG
            .iter()
            .map(|(key, title, default_severity)| {
                let configured = self.rule_settings.get(*key);
                let (technique, technique_name) = rule_mapping(key);
                RuleSetting {
                    key: (*key).to_owned(),
                    title: (*title).to_owned(),
                    enabled: configured.is_none_or(|setting| setting.enabled),
                    severity: configured
                        .map(|setting| setting.severity.clone())
                        .unwrap_or_else(|| (*default_severity).to_owned()),
                    technique: technique.to_owned(),
                    technique_name: technique_name.to_owned(),
                }
            })
            .collect()
    }

    fn update_rule(&mut self, key: &str, input: UpdateRule) -> io::Result<RuleSetting> {
        let (title, _default_severity) = rule_definition(key)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "rule not found"))?;
        if !["High", "Medium", "Info"].contains(&input.severity.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "severity must be High, Medium, or Info",
            ));
        }
        self.flush_archive()?;
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        archive
            .execute(
                "INSERT INTO rule_settings (rule_key, enabled, severity, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(rule_key) DO UPDATE SET enabled=excluded.enabled,
                    severity=excluded.severity, updated_at_ms=excluded.updated_at_ms",
                params![key, input.enabled, input.severity, now_ms()],
            )
            .map_err(io::Error::other)?;
        self.rule_settings.insert(
            key.to_owned(),
            RuleOverride {
                enabled: input.enabled,
                severity: input.severity.clone(),
            },
        );
        self.apply_rule_settings_to_findings();
        let (technique, technique_name) = rule_mapping(key);
        Ok(RuleSetting {
            key: key.to_owned(),
            title: title.to_owned(),
            enabled: input.enabled,
            severity: input.severity,
            technique: technique.to_owned(),
            technique_name: technique_name.to_owned(),
        })
    }

    fn operational_health(&self) -> io::Result<OperationalHealth> {
        self.flush_archive()?;
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let now = now_ms();
        let sensors = {
            let mut statement = archive
                .prepare(
                    "SELECT COALESCE(NULLIF(json_extract(json, '$.sourceSensor'), ''), 'Unnamed sensor'),
                            json_extract(json, '$.sensorSessionId'),
                            MAX(json_extract(json, '$.source')),
                            COUNT(*), MIN(json_extract(json, '$.sensorSequence')),
                            MAX(json_extract(json, '$.sensorSequence')),
                            MAX(COALESCE(NULLIF(json_extract(json, '$.receivedAtMs'), 0), json_extract(json, '$.atMs')))
                     FROM events
                     WHERE json_extract(json, '$.sensorSessionId') IS NOT NULL
                     GROUP BY json_extract(json, '$.sourceSensor'), json_extract(json, '$.sensorSessionId')
                     ORDER BY 7 DESC",
                )
                .map_err(io::Error::other)?;
            statement
                .query_map([], |row| {
                    let event_count: u64 = row.get(3)?;
                    let first_sequence: u64 = row.get(4)?;
                    let last_sequence: u64 = row.get(5)?;
                    let last_seen_ms: u64 = row.get(6)?;
                    let expected = last_sequence.saturating_sub(first_sequence) + 1;
                    let age = now.saturating_sub(last_seen_ms);
                    Ok(SensorHealth {
                        name: row.get(0)?,
                        sensor_session_id: row.get(1)?,
                        source: row.get(2)?,
                        event_count,
                        first_sequence,
                        last_sequence,
                        sequence_gaps: expected.saturating_sub(event_count),
                        last_seen_ms,
                        status: if age <= 120_000 {
                            "active"
                        } else if age <= 1_800_000 {
                            "quiet"
                        } else {
                            "stale"
                        }
                        .to_owned(),
                    })
                })
                .map_err(io::Error::other)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(io::Error::other)?
        };
        let assets = {
            let mut statement = archive
                .prepare(
                    "SELECT address, group_concat(DISTINCT role), COUNT(*), MIN(at_ms), MAX(at_ms),
                            group_concat(DISTINCT protocol)
                     FROM (
                         SELECT json_extract(json, '$.source') AS address, 'source' AS role,
                                json_extract(json, '$.atMs') AS at_ms,
                                COALESCE(json_extract(json, '$.protocol'), upper(json_extract(json, '$.kind'))) AS protocol
                         FROM events
                         UNION ALL
                         SELECT json_extract(json, '$.destinationIp') AS address, 'destination' AS role,
                                json_extract(json, '$.atMs') AS at_ms,
                                COALESCE(json_extract(json, '$.protocol'), upper(json_extract(json, '$.kind'))) AS protocol
                         FROM events
                     )
                     WHERE address IS NOT NULL AND address != ''
                     GROUP BY address ORDER BY MAX(at_ms) DESC LIMIT 500",
                )
                .map_err(io::Error::other)?;
            statement
                .query_map([], |row| {
                    Ok(ObservedAsset {
                        address: row.get(0)?,
                        roles: row.get(1)?,
                        event_count: row.get(2)?,
                        first_seen_ms: row.get(3)?,
                        last_seen_ms: row.get(4)?,
                        protocols: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    })
                })
                .map_err(io::Error::other)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(io::Error::other)?
        };
        let endpoints = {
            let mut statement = archive.prepare(
                "SELECT json_extract(events.json, '$.endpointId'), json_extract(events.json, '$.destinationIp'),
                        json_extract(events.json, '$.atMs')
                 FROM events JOIN (
                     SELECT MAX(sequence) AS last_sequence FROM events
                     WHERE json_extract(json, '$.endpointId') IS NOT NULL
                     GROUP BY json_extract(json, '$.endpointId')
                     ORDER BY last_sequence DESC LIMIT 128
                 ) AS latest ON events.sequence = latest.last_sequence
                 ORDER BY events.sequence DESC"
            ).map_err(io::Error::other)?;
            statement
                .query_map([], |row| {
                    Ok(ObservedEndpoint {
                        id: row.get(0)?,
                        address: row.get(1)?,
                        last_seen_ms: row.get(2)?,
                    })
                })
                .map_err(io::Error::other)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(io::Error::other)?
        };
        Ok(OperationalHealth {
            sensors,
            assets,
            endpoints,
            archive_errors: self.archive_errors + self.writer_errors.load(Ordering::Relaxed),
            active_session_id: self.session_id.clone(),
            sensor_heartbeats: Vec::new(),
            expect_sensors: std::env::var_os("AUTHLENS_EXPECT_SENSORS").is_some(),
        })
    }

    fn capture_report(&self, id: &str) -> io::Result<CaptureReport> {
        self.flush_archive()?;
        let capture = self
            .capture_sessions()?
            .into_iter()
            .find(|capture| capture.id == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "capture session not found"))?;
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let event_types = {
            let mut statement = archive
                .prepare(
                    "SELECT json_extract(json, '$.kind'), COUNT(*) FROM events
                     WHERE json_extract(json, '$.monitorSessionId')=?1
                     GROUP BY json_extract(json, '$.kind') ORDER BY COUNT(*) DESC",
                )
                .map_err(io::Error::other)?;
            statement
                .query_map([id], |row| {
                    Ok(ReportCount {
                        label: row.get(0)?,
                        count: row.get(1)?,
                    })
                })
                .map_err(io::Error::other)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(io::Error::other)?
        };
        let top_sources = {
            let mut statement = archive
                .prepare(
                    "SELECT json_extract(json, '$.source'), COUNT(*) FROM events
                     WHERE json_extract(json, '$.monitorSessionId')=?1
                     GROUP BY json_extract(json, '$.source') ORDER BY COUNT(*) DESC LIMIT 10",
                )
                .map_err(io::Error::other)?;
            statement
                .query_map([id], |row| {
                    Ok(ReportCount {
                        label: row.get(0)?,
                        count: row.get(1)?,
                    })
                })
                .map_err(io::Error::other)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(io::Error::other)?
        };
        let http_errors = archive
            .query_row(
                "SELECT COUNT(*) FROM events
                 WHERE json_extract(json, '$.monitorSessionId')=?1
                   AND (json_extract(json, '$.kind')='http'
                        OR json_extract(json, '$.action')='http_response_observed')
                   AND json_extract(json, '$.status') >= 400",
                [id],
                |row| row.get(0),
            )
            .map_err(io::Error::other)?;
        let findings = match (capture.first_sequence, capture.last_sequence) {
            (Some(first), Some(last)) => self.findings_in_range(first, last, id)?,
            _ => Vec::new(),
        };
        Ok(CaptureReport {
            generated_at_ms: now_ms(),
            capture,
            event_types,
            top_sources,
            findings,
            http_errors,
        })
    }

    fn capture_sessions(&self) -> io::Result<Vec<CaptureSession>> {
        self.flush_archive()?;
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let mut statement = archive.prepare(
            "SELECT c.id,c.title,c.notes,c.review,c.status,c.created_at_ms,c.updated_at_ms,c.event_count,
             (SELECT MIN(sequence) FROM events WHERE json_extract(json,'$.monitorSessionId')=c.id),
             (SELECT MAX(sequence) FROM events WHERE json_extract(json,'$.monitorSessionId')=c.id)
             FROM capture_sessions c
             ORDER BY CASE c.status WHEN 'active' THEN 0 WHEN 'investigation' THEN 1 ELSE 2 END, c.updated_at_ms DESC"
        ).map_err(io::Error::other)?;
        statement
            .query_map([], |row| {
                Ok(CaptureSession {
                    id: row.get(0)?,
                    title: row.get(1)?,
                    notes: row.get(2)?,
                    review: row.get(3)?,
                    status: row.get(4)?,
                    created_at_ms: row.get(5)?,
                    updated_at_ms: row.get(6)?,
                    event_count: row.get(7)?,
                    first_sequence: row.get(8)?,
                    last_sequence: row.get(9)?,
                })
            })
            .map_err(io::Error::other)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)
    }

    fn create_capture_session(&mut self) -> io::Result<CaptureSession> {
        self.flush_archive()?;
        let archive = self
            .archive
            .as_mut()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let now = now_ms();
        let id = new_session_id();
        let title = format!("Capture {}", id.chars().take(8).collect::<String>());
        let transaction = archive.transaction().map_err(io::Error::other)?;
        transaction.execute("UPDATE capture_sessions SET status='investigation',updated_at_ms=?1 WHERE status='active'", [now]).map_err(io::Error::other)?;
        transaction.execute("INSERT INTO capture_sessions (id,title,status,created_at_ms,updated_at_ms,event_count) VALUES (?1,?2,'active',?3,?3,0)", params![id,title,now]).map_err(io::Error::other)?;
        transaction.commit().map_err(io::Error::other)?;
        self.session_id = id;
        self.session_events = 0;
        self.started_ms = now;
        self.events.clear();
        self.live_signal_events.clear();
        self.http_rule_events.clear();
        self.host_rule_events.clear();
        self.findings.clear();
        self.network_scan_windows.clear();
        self.capture_sessions()?
            .into_iter()
            .find(|item| item.status == "active")
            .ok_or_else(|| io::Error::other("new capture session was not created"))
    }

    fn resume_capture_session(&mut self, id: &str) -> io::Result<CaptureSession> {
        self.flush_archive()?;
        let archive = self
            .archive
            .as_mut()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let transaction = archive.transaction().map_err(io::Error::other)?;
        let exists = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM capture_sessions WHERE id=?1)",
                [id],
                |row| row.get::<_, bool>(0),
            )
            .map_err(io::Error::other)?;
        if !exists {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "capture session not found",
            ));
        }
        transaction.execute("UPDATE capture_sessions SET status='investigation',updated_at_ms=?1 WHERE status='active' AND id != ?2", params![now_ms(),id]).map_err(io::Error::other)?;
        transaction
            .execute(
                "UPDATE capture_sessions SET status='active',updated_at_ms=?2 WHERE id=?1",
                params![id, now_ms()],
            )
            .map_err(io::Error::other)?;
        transaction.commit().map_err(io::Error::other)?;
        let summary = self
            .capture_sessions()?
            .into_iter()
            .find(|item| item.id == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "capture session not found"))?;
        self.session_id = summary.id.clone();
        self.session_events = summary.event_count;
        self.started_ms = summary.created_at_ms;
        self.events = {
            let archive = self.archive.as_ref().expect("archive");
            let mut statement = archive.prepare("SELECT json FROM (SELECT sequence,json FROM events WHERE json_extract(json,'$.monitorSessionId')=?1 ORDER BY sequence DESC LIMIT ?2) ORDER BY sequence ASC").map_err(io::Error::other)?;
            statement
                .query_map(params![id, MAX_ANALYSIS_EVENTS], |row| {
                    row.get::<_, String>(0)
                })
                .map_err(io::Error::other)?
                .map(|row| {
                    row.map_err(io::Error::other)
                        .and_then(|json| serde_json::from_str(&json).map_err(io::Error::other))
                })
                .collect::<io::Result<VecDeque<Event>>>()?
        };
        self.findings = match (summary.first_sequence, summary.last_sequence) {
            (Some(first), Some(last)) => self
                .findings_in_range(first, last, id)?
                .into_iter()
                .take(MAX_FINDINGS)
                .collect(),
            _ => VecDeque::new(),
        };
        self.rebuild_live_signal_events();
        self.reload_rule_events()?;
        self.rebuild_network_scan_windows();
        Ok(summary)
    }

    fn update_capture_session(
        &self,
        id: &str,
        input: UpdateCaptureSession,
    ) -> io::Result<CaptureSession> {
        self.flush_archive()?;
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let current = self
            .capture_sessions()?
            .into_iter()
            .find(|item| item.id == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "capture session not found"))?;
        let title = input.title.unwrap_or(current.title);
        if title.trim().is_empty() || title.trim().len() > 120 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "title must be 1–120 characters",
            ));
        }
        let notes = input.notes.unwrap_or(current.notes);
        if notes.len() > 20_000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "notes exceed 20,000 characters",
            ));
        }
        let review = input.review.unwrap_or(current.review);
        if ![
            "unreviewed",
            "true_positive",
            "false_positive",
            "needs_follow_up",
        ]
        .contains(&review.as_str())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid review outcome",
            ));
        }
        let status = input.status.unwrap_or(current.status.clone());
        if !["active", "investigation", "archived"].contains(&status.as_str())
            || (status == "active" && current.status != "active")
            || (status != "active" && current.status == "active")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "use resume to activate a saved capture; start a new capture to close the active one",
            ));
        }
        archive.execute("UPDATE capture_sessions SET title=?2,notes=?3,review=?4,status=?5,updated_at_ms=?6 WHERE id=?1",
            params![id,title.trim(),notes,review,status,now_ms()]).map_err(io::Error::other)?;
        self.capture_sessions()?
            .into_iter()
            .find(|item| item.id == id)
            .ok_or_else(|| io::Error::other("capture session disappeared after save"))
    }

    fn delete_capture_session(&mut self, id: &str) -> io::Result<bool> {
        self.flush_archive()?;
        let summary = self
            .capture_sessions()?
            .into_iter()
            .find(|item| item.id == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "capture session not found"))?;
        let archive = self
            .archive
            .as_mut()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let transaction = archive.transaction().map_err(io::Error::other)?;
        transaction
            .execute("DELETE FROM hunt_bookmarks WHERE session_id=?1", [id])
            .map_err(io::Error::other)?;
        transaction
            .execute(
                "UPDATE hunt_reviews SET assessment='unreviewed', reviewed_at_ms=?1
             WHERE assessment='supported' AND NOT EXISTS(
               SELECT 1 FROM hunt_bookmarks WHERE hunt_id=hunt_reviews.hunt_id)",
                [now_ms()],
            )
            .map_err(io::Error::other)?;
        transaction
            .execute(
                "DELETE FROM events WHERE json_extract(json,'$.monitorSessionId')=?1",
                [id],
            )
            .map_err(io::Error::other)?;
        transaction
            .execute("DELETE FROM finding_history WHERE session_id=?1", [id])
            .map_err(io::Error::other)?;
        transaction
            .execute(
                "DELETE FROM sensor_events WHERE monitor_session_id=?1",
                [id],
            )
            .map_err(io::Error::other)?;
        transaction
            .execute("DELETE FROM capture_sessions WHERE id=?1", [id])
            .map_err(io::Error::other)?;
        transaction.commit().map_err(io::Error::other)?;
        let was_active = summary.status == "active";
        if was_active {
            self.events.clear();
            self.findings.clear();
            self.session_events = 0;
            self.create_capture_session()?;
        }
        Ok(was_active)
    }

    fn confirmed_sensor_gaps(&self, now: u64) -> u64 {
        let mut sessions: HashMap<&str, Vec<(u64, u64)>> = HashMap::new();
        for event in &self.events {
            if let (Some(session), Some(sequence)) =
                (event.sensor_session_id.as_deref(), event.sensor_sequence)
            {
                sessions
                    .entry(session)
                    .or_default()
                    .push((sequence, event.received_at_ms));
            }
        }
        sessions
            .values_mut()
            .map(|events| {
                events.sort_unstable_by_key(|(sequence, _)| *sequence);
                events
                    .windows(2)
                    .filter_map(|pair| {
                        let missing = pair[1].0.saturating_sub(pair[0].0).saturating_sub(1);
                        (missing > 0 && now.saturating_sub(pair[1].1) >= 5_000).then_some(missing)
                    })
                    .sum::<u64>()
            })
            .sum()
    }
}

const RULE_CATALOG: &[(&str, &str, &str)] = &[
    ("ports", "TCP connect scan", "Medium"),
    ("network-scan", "Network service discovery", "Medium"),
    (
        "passive-http-paths",
        "Passive HTTP path enumeration",
        "Medium",
    ),
    ("smb-discovery", "SMB service probing", "Medium"),
    ("rpc-discovery", "RPC service discovery requests", "Medium"),
    ("nfs-export-discovery", "NFS export list requests", "Info"),
    ("smtp-enumeration", "SMTP account enumeration", "Medium"),
    ("icmp-echo", "Repeated blocked ICMP echo", "Medium"),
    ("http-burst", "Rapid web probing", "Medium"),
    ("web-recon", "Correlated web reconnaissance", "High"),
    ("paths", "Web path enumeration", "Medium"),
    ("fingerprint", "Web fingerprinting", "Info"),
    ("sql-injection", "SQL injection pattern", "Medium"),
    ("bank-login", "Password guessing", "Medium"),
    ("bank-followup", "Failed login followed by success", "High"),
    (
        "ssh-followup",
        "SSH sign-in after repeated failures",
        "Medium",
    ),
    ("credential-stuffing", "Credential stuffing", "Medium"),
    ("session-context", "Session context anomaly", "Medium"),
    ("cookie-tamper", "Session cookie tampering", "Medium"),
    ("csrf-validation", "CSRF validation failures", "Medium"),
    ("privilege-boundary", "Privilege boundary probe", "Medium"),
    ("account-enum", "Account object enumeration", "Medium"),
    ("bank-access", "Cross-account access", "High"),
    ("transfers", "Unusual money transfer", "Medium"),
    ("transfer-rejected", "Repeated rejected transfers", "Medium"),
    ("risky-action", "Risky action after login", "High"),
    ("financial-theft", "Possible financial theft", "High"),
    ("admin-export", "Unusual account export", "Medium"),
    ("admin-export-denied", "Denied account export", "Medium"),
    ("application-exhaustion", "Application exhaustion", "Medium"),
    ("dns-unusual", "Unusual DNS query", "Medium"),
    ("dns-beacon", "Possible DNS beaconing", "Medium"),
    ("dns-service-volume", "High-volume DNS traffic", "Medium"),
    (
        "alternative-protocol-volume",
        "Alternative protocol volume",
        "Medium",
    ),
    (
        "host-powershell",
        "Suspicious PowerShell behavior",
        "Medium",
    ),
    ("host-defense", "Windows defense or log change", "High"),
    ("host-atomic", "Atomic Red Team execution", "Info"),
];

fn rule_key(id: &str) -> &str {
    id.split(':').next().unwrap_or(id)
}

fn rule_definition(key: &str) -> Option<(&'static str, &'static str)> {
    RULE_CATALOG
        .iter()
        .find(|(candidate, _, _)| *candidate == key)
        .map(|(_, title, severity)| (*title, *severity))
}

fn rule_mapping(key: &str) -> (&'static str, &'static str) {
    if key == "host-atomic" {
        ("", "Atomic Red Team test")
    } else {
        finding_mapping(&format!("{key}:"))
    }
}

fn finding_mapping(id: &str) -> (&'static str, &'static str) {
    if id.starts_with("sql-injection:") {
        ("T1190", "Exploit Public-Facing Application")
    } else if id.starts_with("host-powershell:") {
        ("T1059.001", "PowerShell")
    } else if id.starts_with("transfers:") || id.starts_with("transfer-rejected:") {
        ("", "Financial transaction behavior")
    } else if id.starts_with("admin-export:") || id.starts_with("admin-export-denied:") {
        ("", "Account data export")
    } else if id.starts_with("host-defense:") {
        if id.contains(":powershell_log_clear") || id.contains(":windows_log_cleared") {
            ("T1685.005", "Clear Windows Event Logs")
        } else if id.contains(":windows_eventlog_disabled") {
            ("T1685.001", "Disable or Modify Windows Event Log")
        } else {
            ("T1562.001", "Impair Defenses: Disable or Modify Tools")
        }
    } else if id.starts_with("credential-stuffing:") {
        ("T1110.004", "Credential Stuffing")
    } else if id.starts_with("risky-action:") {
        ("T1078", "Valid Accounts")
    } else if id.starts_with("financial-theft:") {
        ("T1657", "Financial Theft")
    } else if id.starts_with("application-exhaustion:") {
        ("T1499.003", "Application Exhaustion Flood")
    } else if id.starts_with("network-scan:")
        || id.starts_with("smb-discovery:")
        || id.starts_with("rpc-discovery:")
    {
        ("T1046", "Network Service Discovery")
    } else if id.starts_with("nfs-export-discovery:") {
        ("T1135", "Network Share Discovery")
    } else if id.starts_with("dns-unusual:") || id.starts_with("dns-beacon:") {
        ("T1071.004", "Application Layer Protocol: DNS")
    } else if id.starts_with("dns-service-volume:") {
        ("", "DNS service traffic anomaly")
    } else if id.starts_with("alternative-protocol-volume:") {
        ("T1048", "Exfiltration Over Alternative Protocol")
    } else if id.starts_with("session-context:") {
        ("T1550.004", "Web Session Cookie Use")
    } else if id.starts_with("bank-followup:") || id.starts_with("ssh-followup:") {
        ("T1078", "Valid Accounts")
    } else if id.starts_with("bank-login:") {
        ("T1110.001", "Password Guessing")
    } else if id.starts_with("ports:") {
        ("T1046", "Network Service Discovery")
    } else if id.starts_with("icmp-echo:") {
        ("T1018", "Remote System Discovery")
    } else if id.starts_with("http-burst:") {
        ("T1595", "Active Scanning")
    } else if id.starts_with("web-recon:")
        || id.starts_with("paths:")
        || id.starts_with("passive-http-paths:")
    {
        ("T1595.003", "Wordlist Scanning")
    } else if id.starts_with("account-enum:") {
        ("", "Object-ID Enumeration")
    } else if id.starts_with("bank-access:") {
        ("", "Broken object-level authorization (IDOR)")
    } else if id.starts_with("privilege-boundary:") {
        ("", "Access-control probe")
    } else if id.starts_with("cookie-tamper:") {
        ("", "Session-cookie anomaly")
    } else if id.starts_with("csrf-validation:") {
        ("", "CSRF validation failures")
    } else if id.starts_with("fingerprint:") {
        ("", "Tool fingerprinting")
    } else {
        ("", "Capture health and retention")
    }
}

fn host_finding_mapping(signal: &str) -> (&'static str, &'static str) {
    match signal {
        "powershell_defense_evasion" => ("T1562.001", "Impair Defenses: Disable or Modify Tools"),
        "powershell_log_clear" | "windows_log_cleared" => ("T1685.005", "Clear Windows Event Logs"),
        "windows_eventlog_disabled" => ("T1685.001", "Disable or Modify Windows Event Log"),
        "windows_account_created" => ("T1136.001", "Create Local Account"),
        "windows_privileged_group_member_added" => {
            ("T1098.007", "Additional Local or Domain Groups")
        }
        "windows_scheduled_task_created" => ("T1053.005", "Scheduled Task/Job: Scheduled Task"),
        "atomic_test_execution" => ("", "Atomic Red Team test"),
        _ => ("T1059.001", "PowerShell"),
    }
}

fn account_id(detail: &str) -> Option<u64> {
    let (_, path) = detail.split_once(' ')?;
    let id = path.strip_prefix("/accounts/")?.split('/').next()?;
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    id.parse().ok()
}

impl LabState {
    fn endpoint_exposure(&self) -> io::Result<EndpointExposure> {
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        let inventories =
            {
                let mut statement = archive.prepare(
                "SELECT json FROM endpoint_inventory ORDER BY observed_at_ms DESC LIMIT 200",
            ).map_err(io::Error::other)?;
                statement
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(io::Error::other)?
                    .map(|row| {
                        row.map_err(io::Error::other)
                            .and_then(|json| serde_json::from_str(&json).map_err(io::Error::other))
                    })
                    .collect::<Result<Vec<EndpointInventory>, io::Error>>()?
            };
        let scans = {
            let mut statement = archive
                .prepare("SELECT json FROM exposure_scans ORDER BY scanned_at_ms DESC LIMIT 50")
                .map_err(io::Error::other)?;
            statement
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(io::Error::other)?
                .map(|row| {
                    row.map_err(io::Error::other)
                        .and_then(|json| serde_json::from_str(&json).map_err(io::Error::other))
                })
                .collect::<Result<Vec<ExposureScan>, io::Error>>()?
        };
        Ok(EndpointExposure { inventories, scans })
    }

    fn save_endpoint_inventory(&mut self, inventory: EndpointInventory) -> io::Result<()> {
        let json = serde_json::to_string(&inventory).map_err(io::Error::other)?;
        self.archive.as_ref().ok_or_else(|| io::Error::other("archive unavailable"))?
            .execute(
                "INSERT INTO endpoint_inventory (endpoint_id, observed_at_ms, json) VALUES (?1, ?2, ?3)
                 ON CONFLICT(endpoint_id) DO UPDATE SET observed_at_ms = excluded.observed_at_ms, json = excluded.json
                 WHERE excluded.observed_at_ms >= endpoint_inventory.observed_at_ms",
                params![inventory.endpoint_id, inventory.observed_at_ms, json],
            ).map_err(io::Error::other)?;
        Ok(())
    }

    fn save_exposure_scan(&mut self, scan: ExposureScan) -> io::Result<()> {
        let json = serde_json::to_string(&scan).map_err(io::Error::other)?;
        let archive = self
            .archive
            .as_ref()
            .ok_or_else(|| io::Error::other("archive unavailable"))?;
        archive.execute(
            "INSERT OR REPLACE INTO exposure_scans (scan_id, endpoint_id, scanned_at_ms, json) VALUES (?1, ?2, ?3, ?4)",
            params![scan.scan_id, scan.endpoint_id.as_deref().unwrap_or(""), scan.scanned_at_ms, json],
        ).map_err(io::Error::other)?;
        archive
            .execute(
                "DELETE FROM exposure_scans WHERE scan_id IN (
                SELECT scan_id FROM exposure_scans ORDER BY scanned_at_ms DESC LIMIT -1 OFFSET 50
            )",
                [],
            )
            .map_err(io::Error::other)?;
        Ok(())
    }
}

fn open_archive_reader(path: &PathBuf) -> io::Result<Connection> {
    let archive = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(io::Error::other)?;
    archive
        .busy_timeout(Duration::from_secs(5))
        .map_err(io::Error::other)?;
    archive.execute_batch("BEGIN").map_err(io::Error::other)?;
    Ok(archive)
}

fn read_archive_stats(path: &PathBuf) -> io::Result<ArchiveStats> {
    let archive = open_archive_reader(path)?;
    let mut wal = path.as_os_str().to_os_string();
    wal.push("-wal");
    let bytes = fs::metadata(path)?.len() + fs::metadata(wal).map(|file| file.len()).unwrap_or(0);
    archive
        .query_row(
            "SELECT (SELECT COALESCE(SUM(event_count), 0) FROM capture_sessions),
                (SELECT COUNT(*) FROM finding_history), (SELECT MIN(sequence) FROM events)",
            [],
            |row| {
                Ok(ArchiveStats {
                    events: row.get(0)?,
                    finding_updates: row.get(1)?,
                    first_sequence: row.get(2)?,
                    bytes,
                })
            },
        )
        .map_err(io::Error::other)
}

async fn with_archive_reader<T: Send + 'static>(
    state: Shared,
    read: impl FnOnce(LabState) -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let (path, session_id, archive_errors) = {
        let lab = state.lock().expect("lab state mutex poisoned");
        (
            lab.archive_path
                .clone()
                .ok_or_else(|| io::Error::other("archive unavailable"))?,
            lab.session_id.clone(),
            lab.archive_errors + lab.writer_errors.load(Ordering::Relaxed),
        )
    };
    tokio::task::spawn_blocking(move || {
        read(LabState {
            session_id,
            archive_errors,
            archive: Some(open_archive_reader(&path)?),
            ..LabState::default()
        })
    })
    .await
    .map_err(io::Error::other)?
}

async fn snapshot(
    State(state): State<Shared>,
    Query(query): Query<LiveQuery>,
) -> impl IntoResponse {
    let (path, cache) = {
        let lab = state.lock().expect("lab state mutex poisoned");
        (lab.archive_path.clone(), Arc::clone(&lab.archive_stats))
    };
    let stats = tokio::task::spawn_blocking(move || {
        let mut cached = cache.lock().expect("archive stats mutex poisoned");
        if let Some(path) = path
            && cached
                .as_ref()
                .is_none_or(|(updated, _)| updated.elapsed() >= Duration::from_secs(5))
        {
            match read_archive_stats(&path) {
                Ok(stats) => *cached = Some((Instant::now(), stats)),
                Err(error) => eprintln!("Could not refresh archive totals: {error}"),
            }
        }
        cached.map(|(_, stats)| stats).unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    let mut data = state
        .lock()
        .expect("lab state mutex poisoned")
        .snapshot(stats);
    if let Some(after) = query.after.filter(|_| {
        query.session_id.as_deref() == Some(data.session_id.as_str())
            && query.monitor_started_ms == Some(data.monitor_started_ms)
    }) {
        data.event_sequences = Some(data.events.iter().map(|event| event.sequence).collect());
        data.events.retain(|event| event.sequence > after);
    }
    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(data),
    )
}

async fn sensor_heartbeat(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(mut heartbeat): Json<SensorHeartbeat>,
) -> Result<StatusCode, StatusCode> {
    require_token(&headers)?;
    if !matches!(heartbeat.sensor.as_str(), "vmnet8" | "windows-events") {
        return Err(StatusCode::BAD_REQUEST);
    }
    heartbeat.received_ms = now_ms();
    state
        .lock()
        .expect("lab state mutex poisoned")
        .sensor_heartbeats
        .insert(heartbeat.sensor.clone(), heartbeat);
    Ok(StatusCode::NO_CONTENT)
}

type ApiResult<T> = Result<Json<T>, (StatusCode, String)>;

fn storage_error(error: io::Error) -> (StatusCode, String) {
    eprintln!("AuthLens archive error: {error}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "Archive operation failed".to_owned(),
    )
}

fn valid_exposure_text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

fn valid_exposure_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

fn validate_endpoint_inventory(input: &EndpointInventory) -> bool {
    valid_hex(&input.endpoint_id, 24)
        && valid_exposure_text(&input.hostname, 128)
        && valid_exposure_text(&input.os_name, 180)
        && valid_exposure_text(&input.os_version, 80)
        && valid_exposure_text(&input.os_build, 40)
        && input.observed_at_ms > 0
        && input.observed_at_ms <= now_ms().saturating_add(300_000)
        && input.installed_apps.len() <= 2_000
        && input.checks.len() <= 64
        && input.installed_apps.iter().all(|app| {
            valid_exposure_text(&app.name, 180)
                && app.version.len() <= 100
                && !app.version.chars().any(char::is_control)
                && app.publisher.len() <= 180
                && !app.publisher.chars().any(char::is_control)
                && valid_exposure_text(&app.source, 48)
        })
        && input.checks.iter().all(|check| {
            valid_exposure_id(&check.key)
                && valid_exposure_text(&check.title, 120)
                && matches!(check.status.as_str(), "pass" | "review" | "unknown")
                && matches!(check.severity.as_str(), "High" | "Medium" | "Info")
                && check.observed.len() <= 300
                && !check.observed.chars().any(char::is_control)
                && valid_exposure_text(&check.expected, 240)
        })
}

fn validate_exposure_scan(scan: &ExposureScan) -> bool {
    valid_exposure_id(&scan.scan_id)
        && scan
            .endpoint_id
            .as_deref()
            .is_none_or(|id| valid_hex(id, 24))
        && scan.scanned_at_ms > 0
        && scan.scanned_at_ms <= now_ms().saturating_add(300_000)
        && scan.package_count as usize == scan.packages.len()
        && scan.packages.len() <= 50_000
        && scan.packages.iter().all(|package| {
            valid_exposure_text(&package.name, 300)
                && valid_exposure_text(&package.version, 120)
                && valid_exposure_text(&package.ecosystem, 80)
                && package.source_file.len() <= 180
                && !package.source_file.contains(['/', '\\', ':'])
                && package.vulnerabilities.len() <= 500
                && package.vulnerabilities.iter().all(|vulnerability| {
                    valid_exposure_id(&vulnerability.id)
                        && vulnerability.aliases.len() <= 24
                        && vulnerability
                            .aliases
                            .iter()
                            .all(|alias| valid_exposure_id(alias))
                        && vulnerability.summary.len() <= 3_000
                        && !vulnerability.summary.chars().any(char::is_control)
                        && matches!(
                            vulnerability.severity.as_str(),
                            "Critical" | "High" | "Medium" | "Low" | "Unrated"
                        )
                        && vulnerability
                            .cvss
                            .is_none_or(|score| score.is_finite() && (0.0..=10.0).contains(&score))
                        && vulnerability
                            .fixed_version
                            .as_deref()
                            .is_none_or(|version| {
                                version.len() <= 120 && !version.chars().any(char::is_control)
                            })
                })
        })
}

async fn endpoint_exposure(State(state): State<Shared>) -> ApiResult<EndpointExposure> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .endpoint_exposure()
        .map(Json)
        .map_err(storage_error)
}

async fn ingest_endpoint_inventory(
    State(state): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<EndpointInventory>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_token(&headers).map_err(|status| {
        (
            status,
            "Endpoint inventory authentication failed".to_owned(),
        )
    })?;
    if !validate_endpoint_inventory(&input) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Endpoint inventory failed validation".to_owned(),
        ));
    }
    state
        .lock()
        .expect("lab state mutex poisoned")
        .save_endpoint_inventory(input)
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(storage_error)
}

async fn import_exposure_scan(
    State(state): State<Shared>,
    Json(input): Json<ExposureScan>,
) -> ApiResult<ExposureScan> {
    if !validate_exposure_scan(&input) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Vulnerability scan report failed validation".to_owned(),
        ));
    }
    state
        .lock()
        .expect("lab state mutex poisoned")
        .save_exposure_scan(input.clone())
        .map(|_| Json(input))
        .map_err(storage_error)
}

async fn archive_events(
    State(state): State<Shared>,
    Query(query): Query<EventPageQuery>,
) -> ApiResult<EventPage> {
    if query.query.as_ref().is_some_and(|value| value.len() > 200)
        || query
            .endpoint_id
            .as_deref()
            .is_some_and(|id| !valid_identifier(id, 64))
        || query.source.as_ref().is_some_and(|value| value.len() > 64)
        || query
            .destination
            .as_ref()
            .is_some_and(|value| value.len() > 64)
        || query
            .session_id
            .as_ref()
            .is_some_and(|value| value.len() > 128)
        || query.kind.as_deref().is_some_and(|kind| {
            !matches!(
                kind,
                "connection" | "http" | "icmp" | "host" | "network" | "dns"
            )
        })
        || matches!((query.from_ms, query.to_ms), (Some(from), Some(to)) if from > to)
    {
        return Err((StatusCode::BAD_REQUEST, "Invalid archive search".to_owned()));
    }
    with_archive_reader(state, move |lab| lab.event_page(query))
        .await
        .map(Json)
        .map_err(storage_error)
}

fn hunt_error(error: io::Error) -> (StatusCode, String) {
    match error.kind() {
        io::ErrorKind::InvalidInput => (StatusCode::BAD_REQUEST, error.to_string()),
        io::ErrorKind::NotFound => (StatusCode::NOT_FOUND, error.to_string()),
        _ => storage_error(error),
    }
}

async fn list_hunts(State(state): State<Shared>) -> ApiResult<Vec<Hunt>> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .hunts()
        .map(Json)
        .map_err(hunt_error)
}

async fn create_hunt(State(state): State<Shared>, Json(input): Json<SaveHunt>) -> ApiResult<Hunt> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .save_hunt(None, input)
        .map(Json)
        .map_err(hunt_error)
}

async fn update_hunt(
    State(state): State<Shared>,
    Path(id): Path<String>,
    Json(input): Json<SaveHunt>,
) -> ApiResult<Hunt> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .save_hunt(Some(&id), input)
        .map(Json)
        .map_err(hunt_error)
}

async fn remove_hunt(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .delete_hunt(&id)
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(hunt_error)
}

async fn review_hunt(
    State(state): State<Shared>,
    Path(id): Path<String>,
    Json(input): Json<UpdateHuntReview>,
) -> ApiResult<Hunt> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .update_hunt_review(&id, input)
        .map(Json)
        .map_err(hunt_error)
}

async fn list_hunt_bookmarks(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<Vec<HuntBookmark>> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .hunt_bookmarks(&id)
        .map(Json)
        .map_err(hunt_error)
}

async fn create_hunt_bookmark(
    State(state): State<Shared>,
    Path(id): Path<String>,
    Json(input): Json<SaveBookmark>,
) -> ApiResult<HuntBookmark> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .save_hunt_bookmark(&id, input)
        .map(Json)
        .map_err(hunt_error)
}

async fn remove_hunt_bookmark(
    State(state): State<Shared>,
    Path((id, sequence)): Path<(String, u64)>,
) -> Result<StatusCode, (StatusCode, String)> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .delete_hunt_bookmark(&id, sequence)
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(hunt_error)
}

async fn archived_evidence(
    State(state): State<Shared>,
    Json(input): Json<EventIdsQuery>,
) -> ApiResult<Vec<Event>> {
    if input.session_id.is_empty()
        || input.session_id.len() > 128
        || input.event_ids.len() > MAX_ANALYSIS_EVENTS
        || input.event_ids.contains(&0)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid archived evidence request".to_owned(),
        ));
    }
    state
        .lock()
        .expect("lab state mutex poisoned")
        .events_by_sequence(&input.session_id, &input.event_ids)
        .map(Json)
        .map_err(storage_error)
}

async fn update_finding_triage(
    State(state): State<Shared>,
    Path(id): Path<String>,
    Json(input): Json<UpdateFinding>,
) -> ApiResult<Finding> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .update_finding(&id, input)
        .map(Json)
        .map_err(|error| match error.kind() {
            io::ErrorKind::InvalidInput => (StatusCode::BAD_REQUEST, error.to_string()),
            io::ErrorKind::NotFound => (StatusCode::NOT_FOUND, error.to_string()),
            _ => storage_error(error),
        })
}

async fn list_rules(State(state): State<Shared>) -> Json<Vec<RuleSetting>> {
    Json(state.lock().expect("lab state mutex poisoned").rules())
}

async fn update_rule_config(
    State(state): State<Shared>,
    Path(key): Path<String>,
    Json(input): Json<UpdateRule>,
) -> ApiResult<RuleSetting> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .update_rule(&key, input)
        .map(Json)
        .map_err(|error| match error.kind() {
            io::ErrorKind::InvalidInput => (StatusCode::BAD_REQUEST, error.to_string()),
            io::ErrorKind::NotFound => (StatusCode::NOT_FOUND, error.to_string()),
            _ => storage_error(error),
        })
}

async fn operational_health(State(state): State<Shared>) -> ApiResult<OperationalHealth> {
    let mut health = with_archive_reader(state.clone(), |lab| lab.operational_health())
        .await
        .map_err(storage_error)?;
    health.sensor_heartbeats = state
        .lock()
        .expect("lab state mutex poisoned")
        .sensor_heartbeats
        .values()
        .cloned()
        .collect();
    Ok(Json(health))
}

async fn capture_report(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<CaptureReport> {
    with_archive_reader(state, move |lab| lab.capture_report(&id))
        .await
        .map(Json)
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => (StatusCode::NOT_FOUND, error.to_string()),
            _ => storage_error(error),
        })
}

async fn list_capture_sessions(State(state): State<Shared>) -> ApiResult<Vec<CaptureSession>> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .capture_sessions()
        .map(Json)
        .map_err(storage_error)
}

async fn get_capture_session(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<CaptureSession> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .capture_sessions()
        .map_err(storage_error)?
        .into_iter()
        .find(|item| item.id == id)
        .map(Json)
        .ok_or((
            StatusCode::NOT_FOUND,
            "Capture session not found".to_owned(),
        ))
}

async fn create_capture_session(State(state): State<Shared>) -> ApiResult<CaptureSession> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .create_capture_session()
        .map(Json)
        .map_err(storage_error)
}

fn capture_error(error: io::Error) -> (StatusCode, String) {
    match error.kind() {
        io::ErrorKind::NotFound => (
            StatusCode::NOT_FOUND,
            "Capture session not found".to_owned(),
        ),
        io::ErrorKind::InvalidInput => (StatusCode::BAD_REQUEST, error.to_string()),
        _ => storage_error(error),
    }
}

async fn resume_capture_session(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult<CaptureSession> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .resume_capture_session(&id)
        .map(Json)
        .map_err(capture_error)
}

async fn update_capture_session(
    State(state): State<Shared>,
    Path(id): Path<String>,
    Json(input): Json<UpdateCaptureSession>,
) -> ApiResult<CaptureSession> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .update_capture_session(&id, input)
        .map(Json)
        .map_err(capture_error)
}

async fn delete_capture_session(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    state
        .lock()
        .expect("lab state mutex poisoned")
        .delete_capture_session(&id)
        .map_err(capture_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn track_http(
    State(state): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let started = Instant::now();
    let path = request.uri().path().chars().take(180).collect::<String>();
    let method = request.method().as_str().to_ascii_uppercase();
    let user_agent = request
        .headers()
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(180)
        .collect::<String>();
    let response = next.run(request).await;
    let event = Event {
        at_ms: now_ms(),
        source: peer.ip().to_string(),
        kind: "http".to_owned(),
        detail: format!("{method} {path}"),
        port: 8080,
        status: Some(response.status().as_u16()),
        action: None,
        actor: None,
        target: None,
        outcome: None,
        reason: None,
        user_agent: Some(user_agent.clone()),
        source_sensor: None,
        destination_ip: std::env::var("LAB_BIND_IP").ok(),
        source_port: Some(peer.port()),
        protocol: Some("TCP".to_owned()),
        direction: Some("inbound".to_owned()),
        request_duration_ms: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
        ..Event::default()
    };
    let mut lab = state.lock().expect("lab state mutex poisoned");
    lab.record(event.clone());
    let agent = user_agent.to_ascii_lowercase();
    let path_lower = path.to_ascii_lowercase();
    let known_tool = [
        "nmap",
        "nikto",
        "whatweb",
        "nuclei",
        "gobuster",
        "dirbuster",
        "ffuf",
    ]
    .iter()
    .find(|tool| agent.contains(**tool));
    let known_path = [
        "/.git/",
        "/.env",
        "/wp-admin",
        "/wp-login.php",
        "/xmlrpc.php",
        "/server-status",
        "/phpinfo.php",
        "/actuator/",
        "/swagger",
        "/openapi.json",
        "/graphql",
        "/vendor/phpunit",
        "/config.json",
        "/backup.zip",
        "/api-docs",
        "/.aws/",
        "/.htaccess",
        "/server-status",
        "/admin.php",
        "/credentials",
    ]
    .iter()
    .find(|probe| path_lower.starts_with(**probe));
    let traversal = path_lower.contains("../")
        || path_lower.contains("..%2f")
        || path_lower.contains("%2e%2e")
        || path_lower.contains("%252e%252e");
    if let Some(tool) = known_tool {
        lab.fingerprint(&event, &format!("Tool signature in User-Agent: {tool}"));
    } else if let Some(probe) = known_path {
        lab.fingerprint(
            &event,
            &format!("Common fingerprint path requested: {probe}"),
        );
    } else if traversal {
        lab.fingerprint(&event, "Path contains a directory traversal pattern");
    } else if matches!(
        method.as_str(),
        "OPTIONS" | "TRACE" | "CONNECT" | "DEBUG" | "PUT" | "DELETE" | "PATCH"
    ) {
        lab.fingerprint(&event, &format!("Uncommon HTTP method requested: {method}"));
    }
    response
}

async fn target_home() -> Html<&'static str> {
    Html(include_str!("target.html"))
}

async fn target_missing() -> StatusCode {
    StatusCode::NOT_FOUND
}

async fn listen_probe(listener: TcpListener, port: u16, state: Shared) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let mut lab = state.lock().expect("lab state mutex poisoned");
        lab.record(Event {
            at_ms: now_ms(),
            source: peer.ip().to_string(),
            kind: "connection".to_owned(),
            detail: format!("TCP connection to lab port {port}"),
            port,
            status: None,
            action: None,
            actor: None,
            target: None,
            outcome: None,
            reason: None,
            user_agent: None,
            source_sensor: None,
            destination_ip: std::env::var("LAB_BIND_IP").ok(),
            source_port: Some(peer.port()),
            protocol: Some("TCP".to_owned()),
            direction: Some("inbound".to_owned()),
            ..Event::default()
        });
        drop(stream);
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let process_started_ms = now_ms();
    let database_path = std::env::var_os("AUTHLENS_DB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/data/authlens-live-state.sqlite3"));
    let mut lab_state = LabState::load(database_path)?;
    lab_state.process_started_ms = process_started_ms;
    let state = Arc::new(Mutex::new(lab_state));
    for port in PORTS {
        let listener = TcpListener::bind(("0.0.0.0", port)).await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(error) = listen_probe(listener, port, state).await {
                eprintln!("Lab port {port} stopped: {error}");
            }
        });
    }

    let target = Router::new()
        .route("/", get(target_home))
        .route(
            "/robots.txt",
            get(|| async { "User-agent: *\nDisallow: /admin\n" }),
        )
        .route(
            "/api/health",
            get(|| async { Json(serde_json::json!({"status":"ok"})) }),
        )
        .fallback(target_missing)
        .layer(middleware::from_fn_with_state(state.clone(), track_http))
        .with_state(state.clone());
    let target_listener = TcpListener::bind("0.0.0.0:8080").await?;
    tokio::spawn(async move {
        if let Err(error) = axum::serve(
            target_listener,
            target.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        {
            eprintln!("Target web server stopped: {error}");
        }
    });

    let dist = std::env::var("AUTHLENS_WEB_DIST").unwrap_or_else(|_| "web/dist".to_owned());
    let monitor = Router::new()
        .route("/api/live", get(snapshot))
        .route("/api/sensors/heartbeat", post(sensor_heartbeat))
        .route("/api/events", get(archive_events))
        .route("/api/hunts", get(list_hunts).post(create_hunt))
        .route("/api/hunts/{id}", patch(update_hunt).delete(remove_hunt))
        .route("/api/hunts/{id}/review", patch(review_hunt))
        .route(
            "/api/hunts/{id}/bookmarks",
            get(list_hunt_bookmarks).post(create_hunt_bookmark),
        )
        .route(
            "/api/hunts/{id}/bookmarks/{sequence}",
            axum::routing::delete(remove_hunt_bookmark),
        )
        .route("/api/events/by-sequence", post(archived_evidence))
        .route("/api/findings/{id}", patch(update_finding_triage))
        .route("/api/rules", get(list_rules))
        .route("/api/rules/{key}", patch(update_rule_config))
        .route("/api/health", get(operational_health))
        .route("/api/exposure", get(endpoint_exposure))
        .route("/api/exposure/inventory", post(ingest_endpoint_inventory))
        .route(
            "/api/exposure/scans",
            post(import_exposure_scan).layer(DefaultBodyLimit::max(6 * 1024 * 1024)),
        )
        .route("/api/reports/{id}", get(capture_report))
        .route(
            "/api/capture-sessions",
            get(list_capture_sessions).post(create_capture_session),
        )
        .route(
            "/api/capture-sessions/{id}",
            get(get_capture_session)
                .patch(update_capture_session)
                .delete(delete_capture_session),
        )
        .route(
            "/api/capture-sessions/{id}/resume",
            post(resume_capture_session),
        )
        .route("/api/lab-event", post(ingest))
        .route("/api/host-event", post(ingest_host_event))
        .route(
            "/api/endpoint-auth",
            post(ingest_endpoint_auth).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/api/network-event", post(ingest_network_event))
        .route(
            "/api/network-events",
            post(ingest_network_events).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route("/api/lab-connection", post(ingest_connection))
        .route("/api/lab-icmp", post(ingest_icmp))
        .route_service("/", ServeFile::new(format!("{dist}/index.html")))
        .route_service("/monitor", ServeFile::new(format!("{dist}/index.html")))
        .route_service(
            "/favicon.svg",
            ServeFile::new(format!("{dist}/favicon.svg")),
        )
        .nest_service("/assets", ServeDir::new(format!("{dist}/assets")))
        .with_state(state.clone());
    let monitor_listener = TcpListener::bind("0.0.0.0:3000").await?;
    let network_sensor = Router::new()
        .route("/api/network-event", post(ingest_network_event))
        .route(
            "/api/network-events",
            post(ingest_network_events).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .with_state(state);
    let network_sensor_listener = TcpListener::bind("0.0.0.0:3001").await?;
    tokio::spawn(async move {
        if let Err(error) = axum::serve(network_sensor_listener, network_sensor).await {
            eprintln!("Network sensor listener stopped: {error}");
        }
    });
    println!("AuthLens lab monitor: http://localhost:3000/monitor");
    println!("AuthLens network sensor ingest: port 3001");
    axum::serve(monitor_listener, monitor).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(
        at_ms: u64,
        source: &str,
        kind: &'static str,
        detail: &str,
        port: u16,
        status: Option<u16>,
    ) -> Event {
        Event {
            at_ms,
            source: source.into(),
            kind: kind.to_owned(),
            detail: detail.into(),
            port,
            status,
            action: None,
            actor: None,
            target: None,
            outcome: None,
            reason: None,
            user_agent: None,
            source_sensor: None,
            ..Event::default()
        }
    }

    #[test]
    fn scan_requires_four_distinct_ports_from_one_source_in_window() {
        let mut lab = LabState::default();
        for port in 8081..=8083 {
            lab.record(event(1_000, "192.0.2.1", "connection", "", port, None));
        }
        lab.record(event(1_000, "192.0.2.2", "connection", "", 8084, None));
        lab.record(event(1_000, "192.0.2.1", "connection", "", 8081, None));
        assert!(lab.findings.is_empty());
        lab.record(event(2_000, "192.0.2.1", "connection", "", 8084, None));
        assert_eq!(lab.findings[0].count, 4);
        assert_eq!(lab.findings[0].event_ids, vec![6, 5, 3, 2, 1]);
        lab.record(event(40_000, "192.0.2.3", "connection", "", 8085, None));
        assert_eq!(lab.findings.len(), 1);
    }

    #[test]
    fn sensor_identity_deduplicates_every_event_kind() {
        let mut lab = LabState::default();
        let mut connection = event(1_000, "192.0.2.1", "connection", "", 8081, None);
        connection.sensor_session_id = Some("sensor-session".to_owned());
        connection.sensor_sequence = Some(7);
        let mut host = event(2_000, "192.0.2.1", "host", "", 0, None);
        host.sensor_session_id = connection.sensor_session_id.clone();
        host.sensor_sequence = connection.sensor_sequence;
        lab.record(connection);
        lab.record(host);
        assert_eq!(lab.total_events, 1);
        assert_eq!(lab.events.len(), 1);
    }

    #[test]
    fn csrf_alert_ignores_login_noise_and_links_only_protected_actions() {
        let mut lab = LabState::default();
        for index in 0..31 {
            let mut rejected = event(
                1_000 + index * 1_000,
                "192.0.2.1",
                "http",
                "POST /login",
                8080,
                Some(403),
            );
            rejected.action = Some("csrf_validation_failed".to_owned());
            lab.record(rejected);
        }
        assert!(
            !lab.findings
                .iter()
                .any(|finding| finding.id.starts_with("csrf-validation:"))
        );

        for index in 0..3 {
            let mut rejected = event(
                100_000 + index * 1_000,
                "192.0.2.1",
                "http",
                "POST /transfer",
                8080,
                Some(403),
            );
            rejected.action = Some("csrf_validation_failed".to_owned());
            lab.record(rejected);
        }
        let finding = lab
            .findings
            .iter()
            .find(|finding| finding.id == "csrf-validation:192.0.2.1")
            .unwrap();
        assert_eq!(finding.count, 3);
        assert_eq!(finding.event_ids.len(), 3);
    }

    #[test]
    fn path_enumeration_counts_distinct_missing_and_login_gated_paths() {
        let mut lab = LabState::default();
        for n in 0..5 {
            lab.record(event(
                1_000,
                "192.0.2.1",
                "http",
                &format!("GET /bad/{n}"),
                8080,
                Some(404),
            ));
        }
        lab.record(event(
            1_000,
            "192.0.2.1",
            "http",
            "GET /bad/0",
            8080,
            Some(404),
        ));
        lab.record(event(
            1_000,
            "192.0.2.2",
            "http",
            "GET /bad/5",
            8080,
            Some(404),
        ));
        assert!(lab.findings.is_empty());
        lab.record(event(
            2_000,
            "192.0.2.1",
            "http",
            "GET /bad/5",
            8080,
            Some(404),
        ));
        assert_eq!(lab.findings[0].title, "Possible web path enumeration");
    }

    #[test]
    fn login_redirect_path_sweep_triggers_path_and_correlated_recon_findings() {
        let mut lab = LabState::default();
        let mut homepage = event(1_000, "192.0.2.1", "http", "GET /", 8080, Some(302));
        homepage.action = Some("account_overview_redirect".to_owned());
        lab.record(homepage);

        for n in 0..6 {
            let mut probe = event(
                2_000 + n,
                "192.0.2.1",
                "http",
                &format!("GET /.probe/{n}"),
                8080,
                Some(302),
            );
            probe.action = Some("authentication_required".to_owned());
            lab.record(probe);
        }
        assert!(
            lab.findings
                .iter()
                .any(|finding| finding.title == "Possible web path enumeration")
        );

        for n in 0..6 {
            lab.record(event(
                3_000 + n,
                "192.0.2.1",
                "http",
                "GET /login",
                8080,
                Some(200),
            ));
        }
        let recon = lab
            .findings
            .iter()
            .find(|finding| finding.title == "Possible web reconnaissance burst")
            .expect("login-gated probes should contribute to a correlated burst");
        assert_eq!(recon.severity, "High");
        assert!(
            recon
                .evidence
                .contains("6 distinct missing or login-gated paths")
        );
    }

    #[test]
    fn startup_probe_connections_are_ignored() {
        let mut lab = LabState {
            process_started_ms: 1_000,
            ..LabState::default()
        };
        for port in 8081..=8087 {
            lab.record(event(2_000, "192.0.2.1", "connection", "", port, None));
        }
        assert!(lab.findings.is_empty());
        assert!(lab.events.is_empty());
        for port in 8081..=8084 {
            lab.record(event(11_001, "192.0.2.1", "connection", "", port, None));
        }
        assert_eq!(lab.findings[0].title, "Possible TCP connect scan");
    }

    #[test]
    fn host_observed_connections_are_recorded_immediately() {
        let mut lab = LabState {
            started_ms: 1_000,
            ..LabState::default()
        };
        for port in 8081..=8084 {
            let mut connection = event(2_000, "192.0.2.10", "connection", "", port, None);
            connection.source_sensor = Some("Windows VMnet8 listener".to_owned());
            lab.record(connection);
        }
        assert_eq!(lab.events.len(), 4);
        assert_eq!(lab.findings[0].source, "192.0.2.10");
    }

    #[test]
    fn repeated_blocked_echo_requests_link_to_their_events() {
        let mut lab = LabState::default();
        for at_ms in (1_000..=5_000).step_by(1_000) {
            let mut ping = event(at_ms, "192.0.2.10", "icmp", "ICMP echo request", 0, None);
            ping.action = Some("icmp_echo_request_blocked".to_owned());
            lab.record(ping);
        }
        assert_eq!(lab.findings[0].title, "Repeated blocked ICMP echo requests");
        assert_eq!(lab.findings[0].source, "192.0.2.10");
        assert_eq!(lab.findings[0].event_ids, vec![5, 4, 3, 2, 1]);
        assert_eq!(lab.findings[0].first_ms, 1_000);
    }

    #[test]
    fn accepted_echo_requests_are_activity_without_a_blocked_finding() {
        let mut ping = event(1_000, "192.0.2.10", "icmp", "ICMP echo request", 0, None);
        ping.action = Some("icmp_echo_request_allowed".to_owned());
        ping.outcome = Some("Allowed".to_owned());
        let mut lab = LabState::default();
        lab.record(ping);
        assert_eq!(lab.events.len(), 1);
        assert!(lab.findings.is_empty());
    }

    #[test]
    fn saved_hunt_bookmarks_survive_restart_and_capture_deletion() {
        let path = std::env::temp_dir().join(format!(
            "authlens-hunts-{}.sqlite3",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut lab = LabState::load(path.clone()).unwrap();
        let session_id = lab.session_id.clone();
        lab.record(event(
            1_000,
            "192.0.2.10",
            "http",
            "GET /admin",
            8080,
            Some(403),
        ));
        let hunt = lab
            .save_hunt(
                None,
                SaveHunt {
                    title: "Admin access".into(),
                    hypothesis: "Repeated boundary probes".into(),
                    filters: HuntFilters {
                        query: "admin".into(),
                        kind: "http".into(),
                        source: "192.0.2.10".into(),
                        destination: String::new(),
                        from_ms: None,
                        to_ms: None,
                    },
                },
            )
            .unwrap();
        assert!(
            lab.update_hunt_review(
                &hunt.id,
                UpdateHuntReview {
                    assessment: "supported".into(),
                    conclusion: "Boundary probe observed".into(),
                }
            )
            .is_err()
        );
        assert!(
            lab.save_hunt_bookmark(
                &hunt.id,
                SaveBookmark {
                    sequence: 1,
                    session_id: "wrong-capture".into(),
                    note: String::new(),
                }
            )
            .is_err()
        );
        lab.save_hunt_bookmark(
            &hunt.id,
            SaveBookmark {
                sequence: 1,
                session_id: session_id.clone(),
                note: "Check access policy".into(),
            },
        )
        .unwrap();
        lab.save_hunt_bookmark(
            &hunt.id,
            SaveBookmark {
                sequence: 1,
                session_id: session_id.clone(),
                note: "Confirmed denial".into(),
            },
        )
        .unwrap();
        assert_eq!(lab.hunt_bookmarks(&hunt.id).unwrap().len(), 1);
        let reviewed = lab
            .update_hunt_review(
                &hunt.id,
                UpdateHuntReview {
                    assessment: "supported".into(),
                    conclusion: "Boundary probe observed".into(),
                },
            )
            .unwrap();
        assert_eq!(reviewed.assessment, "supported");
        drop(lab);
        let mut restored = LabState::load(path.clone()).unwrap();
        assert_eq!(restored.hunts().unwrap()[0].title, "Admin access");
        assert_eq!(
            restored.hunt_bookmarks(&hunt.id).unwrap()[0].note,
            "Confirmed denial"
        );
        assert_eq!(
            restored.hunts().unwrap()[0].conclusion,
            "Boundary probe observed"
        );
        let revised = restored
            .save_hunt(
                Some(&hunt.id),
                SaveHunt {
                    title: "Admin access".into(),
                    hypothesis: "Different boundary probe".into(),
                    filters: hunt.filters.clone(),
                },
            )
            .unwrap();
        assert_eq!(revised.assessment, "unreviewed");
        assert_eq!(restored.hunt_bookmarks(&hunt.id).unwrap().len(), 1);
        restored.create_capture_session().unwrap();
        assert!(!restored.delete_capture_session(&session_id).unwrap());
        assert!(restored.hunt_bookmarks(&hunt.id).unwrap().is_empty());
        assert_eq!(restored.hunts().unwrap()[0].assessment, "unreviewed");
        drop(restored);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn archive_text_search_matches_visible_fields_not_json_keys() {
        let path = std::env::temp_dir().join(format!(
            "authlens-search-fields-{}.sqlite3",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut lab = LabState::load(path.clone()).unwrap();
        let mut admin = event(1_000, "192.0.2.10", "http", "POST /login", 8080, Some(302));
        admin.actor = Some("admin".into());
        lab.record(admin);
        let matching = lab
            .event_page(EventPageQuery {
                query: Some("admin".into()),
                all_sessions: true,
                ..EventPageQuery::default()
            })
            .unwrap();
        assert_eq!(matching.events.len(), 1);
        let not_a_field = lab
            .event_page(EventPageQuery {
                query: Some("monitorSessionId".into()),
                all_sessions: true,
                ..EventPageQuery::default()
            })
            .unwrap();
        assert!(not_a_field.events.is_empty());
        drop(lab);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn archive_query_defaults_to_current_capture() {
        let query: EventPageQuery =
            serde_json::from_str(r#"{"sessionId":"capture","limit":200}"#).unwrap();
        assert_eq!(query.session_id.as_deref(), Some("capture"));
        assert!(!query.all_sessions);
    }

    #[test]
    fn bulk_flows_do_not_displace_the_events_behind_a_sign_in_finding() {
        let mut lab = LabState::default();
        let when = 1_800_000;
        for step in 0..4 {
            let mut sign_in = event(when + step, "192.0.2.10", "http", "POST /login", 8080, None);
            sign_in.actor = Some("analyst".to_owned());
            sign_in.action = Some(
                if step == 3 {
                    "login_success"
                } else {
                    "login_failed"
                }
                .to_owned(),
            );
            sign_in.session_ref = (step == 3).then(|| "synthetic-session".to_owned());
            lab.record(sign_in);
        }
        for _ in 0..MAX_ANALYSIS_EVENTS {
            lab.record(event(
                when + 4,
                "192.0.2.20",
                "network",
                "Observed flow",
                443,
                None,
            ));
        }
        assert!(lab.events.iter().all(|event| event.kind == "network"));

        let mut action = event(
            when + 5,
            "192.0.2.11",
            "http",
            "Account activity",
            8080,
            None,
        );
        action.actor = Some("analyst".to_owned());
        action.action = Some("cross_account_read".to_owned());
        action.session_ref = Some("synthetic-session".to_owned());
        lab.record(action);
        let finding = lab
            .findings
            .iter()
            .find(|finding| finding.id == "risky-action:synthetic-session")
            .unwrap();
        assert_eq!(finding.event_ids, vec![lab.total_events, 4, 3, 2, 1]);
    }

    #[test]
    fn archive_survives_live_window_and_restart() {
        let path = std::env::temp_dir().join(format!(
            "authlens-archive-{}.sqlite3",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut lab = LabState::load(path.clone()).unwrap();
        for index in 1..=520 {
            let mut ping = event(index, "192.0.2.10", "icmp", "ICMP echo request", 0, None);
            ping.action = Some("icmp_echo_request_allowed".to_owned());
            if index == 1 {
                ping.sensor_session_id = Some("persisted-sensor".to_owned());
                ping.sensor_sequence = Some(1);
            }
            lab.record(ping);
        }
        for index in 0..110 {
            let trigger = lab.events[index].clone();
            lab.upsert(
                format!("test:{index}"),
                "Test signal",
                "Info",
                &trigger,
                "Evidence".into(),
                1,
            );
        }
        assert_eq!(lab.findings.len(), MAX_FINDINGS);
        assert_eq!(
            lab.findings_in_range(1, 520, &lab.session_id)
                .unwrap()
                .len(),
            110
        );
        lab.flush_archive().unwrap();
        drop(lab);
        let mut restored = LabState::load(path.clone()).unwrap();
        let restored_snapshot = restored.snapshot(read_archive_stats(&path).unwrap());
        assert_eq!(restored_snapshot.events.len(), 520);
        assert_eq!(restored_snapshot.first_sequence, Some(1));
        assert_eq!(restored_snapshot.last_sequence, Some(520));
        assert_eq!(restored_snapshot.archived_events, 520);
        assert_eq!(
            restored
                .findings_in_range(1, 520, &restored.session_id)
                .unwrap()
                .len(),
            110
        );
        let oldest = restored
            .event_page(EventPageQuery {
                before: Some(21),
                limit: Some(100),
                ..EventPageQuery::default()
            })
            .unwrap();
        assert_eq!(oldest.events.len(), 20);
        assert_eq!(oldest.events.last().unwrap().sequence, 1);
        let total_before_duplicate = restored.total_events;
        let mut duplicate = event(600, "192.0.2.10", "network", "duplicate", 53, None);
        duplicate.sensor_session_id = Some("persisted-sensor".to_owned());
        duplicate.sensor_sequence = Some(1);
        restored.record(duplicate);
        assert_eq!(restored.total_events, total_before_duplicate);
        let evidence = restored
            .events_by_sequence(&restored.session_id, &[1, 520, 1, 999])
            .unwrap();
        assert_eq!(
            evidence
                .iter()
                .map(|event| event.sequence)
                .collect::<Vec<_>>(),
            vec![1, 520]
        );
        drop(restored);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn archive_search_spans_capture_sessions() {
        let path = std::env::temp_dir().join(format!(
            "authlens-search-{}.sqlite3",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut lab = LabState::load(path.clone()).unwrap();
        let first_session = lab.session_id.clone();
        lab.record(event(
            1_000,
            "192.0.2.10",
            "http",
            "shared archive marker from first capture",
            8080,
            Some(200),
        ));
        lab.create_capture_session().unwrap();
        let second_session = lab.session_id.clone();
        lab.record(event(
            2_000,
            "192.0.2.20",
            "dns",
            "shared archive marker from second capture",
            53,
            None,
        ));

        let all_sessions = lab
            .event_page(EventPageQuery {
                all_sessions: true,
                query: Some("shared archive marker".into()),
                limit: Some(100),
                ..EventPageQuery::default()
            })
            .unwrap();
        assert_eq!(all_sessions.events.len(), 2);
        assert!(
            all_sessions
                .events
                .iter()
                .any(|event| event.monitor_session_id == first_session)
        );
        assert!(
            all_sessions
                .events
                .iter()
                .any(|event| event.monitor_session_id == second_session)
        );

        let active_only = lab
            .event_page(EventPageQuery {
                query: Some("shared archive marker".into()),
                limit: Some(100),
                ..EventPageQuery::default()
            })
            .unwrap();
        assert_eq!(active_only.events.len(), 1);
        assert_eq!(active_only.events[0].monitor_session_id, second_session);

        drop(lab);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn finding_triage_survives_restart() {
        let path = std::env::temp_dir().join(format!(
            "authlens-triage-{}.sqlite3",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut lab = LabState::load(path.clone()).unwrap();
        let trigger = event(1_000, "192.0.2.10", "http", "login failed", 8080, Some(401));
        lab.record(trigger);
        let trigger = lab.events.back().unwrap().clone();
        lab.upsert(
            "triage:test".into(),
            "Triage test",
            "Medium",
            &trigger,
            "Evidence".into(),
            1,
        );
        let updated = lab
            .update_finding(
                "triage:test",
                UpdateFinding {
                    triage_status: "investigating".into(),
                    assignee: "Analyst One".into(),
                    analyst_note: "Validated source and scope.".into(),
                },
            )
            .unwrap();
        assert_eq!(updated.triage_status, "investigating");
        lab.flush_archive().unwrap();
        drop(lab);

        let restored = LabState::load(path.clone()).unwrap();
        let finding = restored
            .findings
            .iter()
            .find(|finding| finding.id == "triage:test")
            .unwrap();
        assert_eq!(finding.assignee, "Analyst One");
        assert_eq!(finding.analyst_note, "Validated source and scope.");
        assert!(finding.triage_updated_ms.is_some());

        drop(restored);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rule_disable_and_severity_override_are_enforced_and_persisted() {
        let path = std::env::temp_dir().join(format!(
            "authlens-rules-{}.sqlite3",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut lab = LabState::load(path.clone()).unwrap();
        lab.update_rule(
            "fingerprint",
            UpdateRule {
                enabled: false,
                severity: "Info".into(),
            },
        )
        .unwrap();
        lab.record(event(1_000, "192.0.2.10", "http", "GET /", 8080, Some(200)));
        let trigger = lab.events.front().unwrap().clone();
        lab.fingerprint(&trigger, "test fingerprint");
        assert!(lab.findings.is_empty());

        lab.update_rule(
            "fingerprint",
            UpdateRule {
                enabled: true,
                severity: "High".into(),
            },
        )
        .unwrap();
        lab.fingerprint(&trigger, "test fingerprint");
        assert_eq!(lab.findings[0].severity, "High");
        drop(lab);

        let restored = LabState::load(path.clone()).unwrap();
        let setting = restored.rule_settings.get("fingerprint").unwrap();
        assert!(setting.enabled);
        assert_eq!(setting.severity, "High");
        assert_eq!(
            restored
                .findings
                .iter()
                .find(|finding| finding.id.starts_with("fingerprint:"))
                .unwrap()
                .severity,
            "High"
        );

        drop(restored);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn smtp_enumeration_links_commands_without_counting_server_replies() {
        let mut lab = LabState::default();
        let time = now_ms();
        let observe = |sequence, action, source, dest, from, to, status: Option<u16>| {
            let input = serde_json::from_value(serde_json::json!({
                "sourceIp": source,
                "destinationIp": dest,
                "sourcePort": from,
                "destinationPort": to,
                "protocol": "TCP",
                "direction": if from == 25 { "outbound" } else { "inbound" },
                "serviceAction": action,
                "serviceStatus": status,
                "observedAtMs": time,
                "sensorSessionId": "000000000000000000000005",
                "sensorSequence": sequence
            }))
            .unwrap();
            network_observation_to_event(input)
        };
        let client = "192.0.2.5";
        let server = "192.0.2.10";
        let client_port = 41000;
        for sequence in 1..=2 {
            lab.record(
                observe(
                    sequence,
                    "smtp_vrfy_observed",
                    client,
                    server,
                    client_port,
                    25,
                    None,
                )
                .unwrap(),
            );
        }
        let reply = observe(
            3,
            "smtp_reply_observed",
            server,
            client,
            25,
            client_port,
            Some(252),
        )
        .unwrap();
        assert!(reply.detail.contains("252"));
        assert_eq!(reply.status, None);
        lab.record(reply);
        assert!(lab.findings.is_empty());
        lab.record(
            observe(
                4,
                "smtp_expn_observed",
                client,
                server,
                client_port,
                25,
                None,
            )
            .unwrap(),
        );
        let finding = &lab.findings[0];
        assert_eq!(finding.id, "smtp-enumeration:192.0.2.5:192.0.2.10");
        assert_eq!(finding.event_ids, vec![4, 2, 1]);
        assert!(
            observe(
                5,
                "smtp_reply_observed",
                server,
                client,
                26,
                client_port,
                Some(252)
            )
            .is_err()
        );
    }

    #[test]
    fn network_scan_excludes_parsed_dns_queries_but_keeps_unclassified_port_53() {
        let mut lab = LabState::default();
        let time = now_ms();
        let source = "192.0.2.5";
        let target = "192.0.2.10";
        for port in 8000..8009 {
            let mut flow = event(time, source, "network", "", port, None);
            flow.destination_ip = Some(target.into());
            lab.record(flow);
        }

        let query = serde_json::from_value(serde_json::json!({
            "sourceIp": source,
            "destinationIp": "192.0.2.53",
            "sourcePort": 40357,
            "destinationPort": 53,
            "protocol": "UDP",
            "direction": "inbound",
            "dnsRequest": true,
            "observedAtMs": time,
            "sensorSessionId": "000000000000000000000005",
            "sensorSequence": 1
        }))
        .unwrap();
        lab.record(network_observation_to_event(query).unwrap());
        assert!(lab.findings.is_empty());
        let dns_sequence = lab.events.front().unwrap().sequence;
        assert!(raw_network_flow(lab.events.front().unwrap()));

        lab.rebuild_network_scan_windows();
        let mut probe = event(time, source, "network", "", 53, None);
        probe.destination_ip = Some(target.into());
        lab.record(probe);

        let finding = &lab.findings[0];
        assert_eq!(finding.id, format!("network-scan:{source}"));
        assert_eq!(finding.count, 10);
        assert!(
            finding
                .evidence
                .starts_with("10 distinct destination ports across 1 ")
        );
        assert_eq!(finding.event_ids.len(), 10);
        assert!(!finding.event_ids.contains(&dns_sequence));
    }

    #[test]
    fn passive_service_findings_keep_target_context_and_ignore_dns_replies() {
        let mut lab = LabState::default();
        let time = now_ms();
        for port in 40000..40012 {
            let mut reply = event(time, "192.0.2.53", "network", "DNS reply", port, None);
            reply.destination_ip = Some("192.0.2.10".into());
            reply.source_port = Some(53);
            reply.action = Some("dns_reply_flow".into());
            lab.record(reply);
        }
        assert!(lab.findings.is_empty());

        let observe = |lab: &mut LabState, target: &str, port, action, path: Option<String>| {
            let mut request = event(time, "192.0.2.5", "network", action, port, None);
            request.destination_ip = Some(target.into());
            request.action = Some(action.into());
            request.target = path;
            lab.record(request);
        };
        for i in 0..6 {
            let target = if i < 3 { "192.0.2.10" } else { "192.0.2.11" };
            observe(
                &mut lab,
                target,
                80,
                "http_request_observed",
                Some(format!("/page-{i}")),
            );
        }
        assert!(lab.findings.is_empty());
        for i in 3..6 {
            observe(
                &mut lab,
                "192.0.2.10",
                80,
                "http_request_observed",
                Some(format!("/page-{i}")),
            );
        }
        observe(&mut lab, "192.0.2.10", 139, "smb_negotiate_observed", None);
        observe(&mut lab, "192.0.2.10", 445, "smb_negotiate_observed", None);
        observe(
            &mut lab,
            "192.0.2.10",
            111,
            "rpc_program_list_observed",
            None,
        );
        observe(
            &mut lab,
            "192.0.2.10",
            50_000,
            "nfs_export_list_observed",
            None,
        );
        for (key, references) in [
            ("passive-http-paths", 6),
            ("smb-discovery", 2),
            ("rpc-discovery", 1),
            ("nfs-export-discovery", 1),
        ] {
            let finding = lab
                .findings
                .iter()
                .find(|finding| rule_key(&finding.id) == key)
                .unwrap();
            assert_eq!(finding.event_ids.len(), references);
        }
        assert_eq!(lab.findings.len(), 4);
    }

    #[test]
    fn ssh_findings_and_history_follow_endpoint_identity_across_address_changes() {
        let path =
            std::env::temp_dir().join(format!("authlens-endpoint-{}.sqlite3", new_session_id()));
        let mut lab = LabState::load(path.clone()).unwrap();
        let time = now_ms();
        let ssh = |endpoint: &str, address: &str, action: &str| Event {
            at_ms: time,
            source: "192.0.2.8".into(),
            kind: "host".into(),
            endpoint_id: Some(endpoint.into()),
            destination_ip: Some(address.into()),
            actor: Some("analyst".into()),
            action: Some(action.into()),
            ..Event::default()
        };
        for _ in 0..5 {
            lab.record(ssh("host-a", "192.0.2.10", "ssh_login_failed"));
        }
        lab.record(ssh("host-b", "192.0.2.10", "ssh_login_succeeded"));
        assert!(lab.findings.is_empty());
        lab.record(ssh("host-a", "192.0.2.11", "ssh_login_succeeded"));
        assert_eq!(lab.findings.len(), 1);
        assert_eq!(lab.findings[0].event_ids, [7, 5, 4, 3, 2, 1]);
        let page = lab
            .event_page(EventPageQuery {
                endpoint_id: Some("host-a".into()),
                all_sessions: true,
                ..EventPageQuery::default()
            })
            .unwrap();
        assert_eq!(page.events.len(), 6);
        assert_eq!(
            lab.operational_health().unwrap().endpoints[0].address,
            "192.0.2.11"
        );
        drop(lab);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn operational_health_lists_sensor_and_observed_assets() {
        let path = std::env::temp_dir().join(format!(
            "authlens-health-{}.sqlite3",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut lab = LabState::load(path.clone()).unwrap();
        let mut flow = event(
            now_ms(),
            "192.0.2.10",
            "network",
            "TCP inbound flow",
            8080,
            None,
        );
        flow.destination_ip = Some("192.0.2.20".into());
        flow.source_sensor = Some("Test network sensor".into());
        flow.sensor_session_id = Some("a1b2c3d4".into());
        flow.sensor_sequence = Some(1);
        flow.protocol = Some("TCP".into());
        lab.record(flow);

        let health = lab.operational_health().unwrap();
        assert_eq!(health.sensors.len(), 1);
        assert_eq!(health.sensors[0].name, "Test network sensor");
        assert_eq!(health.sensors[0].status, "active");
        assert!(
            health
                .assets
                .iter()
                .any(|asset| asset.address == "192.0.2.10")
        );
        assert!(
            health
                .assets
                .iter()
                .any(|asset| asset.address == "192.0.2.20")
        );

        drop(lab);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn capture_report_uses_full_archived_session() {
        let path = std::env::temp_dir().join(format!(
            "authlens-report-{}.sqlite3",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut lab = LabState::load(path.clone()).unwrap();
        let session_id = lab.session_id.clone();
        lab.record(event(1_000, "192.0.2.10", "http", "GET /", 8080, Some(404)));
        lab.record(event(2_000, "192.0.2.20", "dns", "query", 53, None));
        let trigger = lab.events.front().unwrap().clone();
        lab.upsert(
            "fingerprint:192.0.2.20".into(),
            "Possible web fingerprinting",
            "Info",
            &trigger,
            "Test evidence".into(),
            1,
        );

        let report = lab.capture_report(&session_id).unwrap();
        assert_eq!(report.capture.event_count, 2);
        assert_eq!(report.event_types.len(), 2);
        assert_eq!(report.top_sources.len(), 2);
        assert_eq!(report.http_errors, 1);
        assert_eq!(report.findings.len(), 1);

        drop(lab);
        let _ = fs::remove_file(path);
    }
}
