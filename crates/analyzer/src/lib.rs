use std::collections::{BTreeMap, HashMap, HashSet};

mod live_evtx;

use evtx::EvtxParser;
use js_sys::{Array, Reflect, Uint8Array};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

const MAX_CASE_BYTES: usize = 25 * 1024 * 1024;
const MAX_EVENTS: usize = 100_000;
const MAX_FINDINGS: usize = 500;
const BRUTE_FORCE_COUNT: usize = 5;
const SPRAY_ACCOUNTS: usize = 5;
const SPRAY_FAILURES: usize = 8;
const TEN_MINUTES: i64 = 10 * 60;
const THIRTY_MINUTES: i64 = 30 * 60;
const MAX_LIVE_EVENTS: usize = MAX_EVENTS;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct LiveEvent {
    at_ms: u64,
    source: String,
    kind: String,
    detail: String,
    port: u16,
    status: Option<u16>,
    action: Option<String>,
    actor: Option<String>,
    target: Option<String>,
    outcome: Option<String>,
    reason: Option<String>,
    user_agent: Option<String>,
    source_sensor: Option<String>,
    sequence: Option<u64>,
    monitor_session_id: Option<String>,
    received_at_ms: Option<u64>,
    server_time_ms: Option<u64>,
    session_ref: Option<String>,
    actor_role: Option<String>,
    sensor_session_id: Option<String>,
    sensor_sequence: Option<u64>,
    host_event_id: Option<u32>,
    host_record_id: Option<u64>,
    host_channel: Option<String>,
    amount_minor: Option<u64>,
    record_count: Option<u32>,
    credential_pair_ref: Option<String>,
    request_duration_ms: Option<u32>,
    destination_ip: Option<String>,
    source_port: Option<u16>,
    protocol: Option<String>,
    direction: Option<String>,
    dns_query: Option<String>,
    dns_type: Option<String>,
    bytes_sent: Option<u64>,
    bytes_received: Option<u64>,
    sql_injection_signal: bool,
    cookie_anomaly: bool,
    role_change_attempt: bool,
    events_outside_retention: Option<u64>,
    sensor_sequence_gaps: Option<u64>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthEvent {
    timestamp: String,
    source_ip: String,
    username: String,
    actor: Option<String>,
    outcome: String,
    category: String,
    action: String,
    platform: String,
    source_file: String,
    event_id: Option<u32>,
    #[serde(skip)]
    lab: Option<LabObservation>,
    #[serde(skip_serializing)]
    epoch: Option<i64>,
}

#[derive(Clone)]
struct LabObservation {
    at_ms: Option<i64>,
    kind: String,
    detail: String,
    port: Option<u16>,
    status: Option<u16>,
    action: Option<String>,
    actor: Option<String>,
    target: Option<String>,
    user_agent: Option<String>,
    sequence: Option<u64>,
    monitor_session_id: Option<String>,
    received_at_ms: Option<u64>,
    server_time_ms: Option<u64>,
    session_ref: Option<String>,
    actor_role: Option<String>,
    sensor_session_id: Option<String>,
    sensor_sequence: Option<u64>,
    amount_minor: Option<u64>,
    record_count: Option<u32>,
    credential_pair_ref: Option<String>,
    request_duration_ms: Option<u32>,
    destination_ip: Option<String>,
    protocol: Option<String>,
    direction: Option<String>,
    dns_query: Option<String>,
    dns_type: Option<String>,
    bytes_sent: Option<u64>,
    sql_injection_signal: bool,
    cookie_anomaly: bool,
    role_change_attempt: bool,
    events_outside_retention: Option<u64>,
    sensor_sequence_gaps: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Alert {
    id: String,
    title: String,
    severity: String,
    description: String,
    source_ip: String,
    username: Option<String>,
    actor: Option<String>,
    source_files: Vec<String>,
    count: usize,
    first_seen: String,
    last_seen: String,
    technique: String,
    technique_name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    events: Vec<AuthEvent>,
    alerts: Vec<Alert>,
    source_files: Vec<String>,
    parsed_lines: usize,
    skipped_lines: usize,
    truncated: bool,
    findings_truncated: bool,
}

#[wasm_bindgen]
pub fn export_live_evtx(events: JsValue) -> Result<Vec<u8>, JsValue> {
    let events: Vec<LiveEvent> = serde_wasm_bindgen::from_value(events)
        .map_err(|_| JsValue::from_str("Invalid live event data."))?;
    if events.len() > MAX_LIVE_EVENTS {
        return Err(JsValue::from_str(
            "The live export contains too many events.",
        ));
    }
    live_evtx::encode(&events).map_err(|_| JsValue::from_str("Could not create the EVTX file."))
}

struct InputFile {
    name: String,
    content: FileContent,
}

enum FileContent {
    Text(String),
    Bytes(Vec<u8>),
}

#[wasm_bindgen]
pub fn analyze_case(files: JsValue, year: i32) -> Result<JsValue, JsValue> {
    if !Array::is_array(&files) {
        return Err(JsValue::from_str("Choose one or more log files."));
    }
    let files = Array::from(&files);
    if files.length() == 0 {
        return Err(JsValue::from_str("Choose one or more log files."));
    }

    let mut inputs = Vec::with_capacity(files.length() as usize);
    let mut total_bytes = 0usize;
    for value in files.iter() {
        let name = Reflect::get(&value, &JsValue::from_str("name"))?
            .as_string()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| JsValue::from_str("Each log file needs a name."))?;
        let content = Reflect::get(&value, &JsValue::from_str("content"))?;
        let is_evtx = name.to_ascii_lowercase().ends_with(".evtx");
        let content = if is_evtx {
            if content.is_string() || content.is_null() || content.is_undefined() {
                return Err(JsValue::from_str(
                    "Windows EVTX files must be read as binary data.",
                ));
            }
            let bytes = Uint8Array::new(&content).to_vec();
            total_bytes = total_bytes.saturating_add(bytes.len());
            FileContent::Bytes(bytes)
        } else {
            let text = content
                .as_string()
                .ok_or_else(|| JsValue::from_str("Linux log files must be read as text."))?;
            total_bytes = total_bytes.saturating_add(text.len());
            FileContent::Text(text)
        };
        if total_bytes > MAX_CASE_BYTES {
            return Err(JsValue::from_str(
                "The selected files exceed the 25 MB total case limit.",
            ));
        }
        inputs.push(InputFile { name, content });
    }

    let source_files = inputs.iter().map(|file| file.name.clone()).collect();
    let mut events = Vec::new();
    let mut skipped_lines = 0;
    let mut truncated = false;

    'files: for file in inputs {
        match file.content {
            FileContent::Text(input) => {
                for line in input.lines() {
                    if events.len() >= MAX_EVENTS {
                        truncated = true;
                        break 'files;
                    }
                    if let Some(event) = parse_linux_line(line, year, &file.name) {
                        events.push(event);
                    } else if looks_like_supported_linux_event(line) {
                        skipped_lines += 1;
                    }
                }
            }
            FileContent::Bytes(input) => {
                let mut parser = EvtxParser::from_buffer(input).map_err(|error| {
                    JsValue::from_str(&format!("Could not read {}: {error}", file.name))
                })?;
                for record in parser.records() {
                    if events.len() >= MAX_EVENTS {
                        truncated = true;
                        break 'files;
                    }
                    let Ok(record) = record else {
                        skipped_lines += 1;
                        continue;
                    };
                    match parse_evtx_record(&record.data, &file.name) {
                        Ok(Some(event)) => events.push(event),
                        Ok(None) => {}
                        Err(()) => skipped_lines += 1,
                    }
                }
            }
        }
    }

    make_report(events, source_files, skipped_lines, truncated)
}

fn parse_linux_line(line: &str, year: i32, source_file: &str) -> Option<AuthEvent> {
    parse_ssh_line(line, year, source_file)
        .or_else(|| parse_sudo_line(line, year, source_file))
        .or_else(|| parse_audit_line(line, source_file))
}

fn parse_ssh_line(line: &str, year: i32, source_file: &str) -> Option<AuthEvent> {
    let auth = authlens_endpoint::parse_ssh_auth(line)?;
    let (timestamp, epoch) = parse_syslog_time(line, year)
        .map(|(stamp, value)| (stamp, Some(value)))
        .unwrap_or_else(|| ("Unknown time".to_string(), None));

    Some(AuthEvent {
        timestamp,
        source_ip: auth.client.to_string(),
        username: auth.account.to_string(),
        actor: None,
        outcome: auth.outcome.outcome().to_owned(),
        category: "authentication".to_string(),
        action: auth.outcome.label().to_owned(),
        platform: "Linux".to_string(),
        source_file: source_file.to_string(),
        event_id: None,
        lab: None,
        epoch,
    })
}

fn parse_sudo_line(line: &str, year: i32, source_file: &str) -> Option<AuthEvent> {
    let (prefix, details) = line.split_once("sudo:")?;
    let (actor, details) = details.split_once(':')?;
    let actor = actor.trim();
    let target = details
        .split(';')
        .find_map(|part| part.trim().strip_prefix("USER="))?
        .trim();
    let command = details
        .split(';')
        .find_map(|part| part.trim().strip_prefix("COMMAND="))?
        .trim();
    if actor.is_empty() || command.is_empty() {
        return None;
    }
    let (timestamp, epoch) = parse_syslog_time(prefix.trim(), year)
        .map(|(stamp, value)| (stamp, Some(value)))
        .unwrap_or_else(|| ("Unknown time".to_string(), None));
    Some(AuthEvent {
        timestamp,
        source_ip: "Unknown".to_string(),
        username: target.to_string(),
        actor: Some(actor.to_string()),
        outcome: "activity".to_string(),
        category: "privilege".to_string(),
        action: format!("Sudo command as {target}: {command}"),
        platform: "Linux".to_string(),
        source_file: source_file.to_string(),
        event_id: None,
        lab: None,
        epoch,
    })
}

fn parse_audit_line(line: &str, source_file: &str) -> Option<AuthEvent> {
    let fields = parse_key_values(line);
    let record_type = fields.get("type")?;
    let (category, action, account_field) = match record_type.as_str() {
        "ADD_USER" => ("account_change", "Linux user account created", "acct"),
        "DEL_USER" => ("account_change", "Linux user account deleted", "acct"),
        "ADD_GROUP" => ("account_change", "Linux group created", "acct"),
        "DEL_GROUP" => ("account_change", "Linux group deleted", "acct"),
        "USER_CHAUTHTOK" => ("account_change", "Linux user password changed", "acct"),
        _ => return None,
    };
    let epoch = parse_audit_epoch(line)?;
    let target = fields
        .get(account_field)
        .or_else(|| fields.get("name"))
        .or_else(|| fields.get("id"))
        .map(String::as_str)
        .unwrap_or("Unknown");
    let result = fields.get("res").map(String::as_str).unwrap_or("success");
    let action = if matches!(result, "failed" | "no") {
        format!("Attempted: {action}")
    } else {
        action.to_string()
    };
    let actor = fields
        .get("auid")
        .or_else(|| fields.get("uid"))
        .filter(|value| value.as_str() != "4294967295" && value.as_str() != "-1")
        .map(|value| format!("UID {value}"));
    let source_ip = fields
        .get("addr")
        .filter(|value| !value.is_empty() && value.as_str() != "?" && value.as_str() != "-")
        .cloned()
        .unwrap_or_else(|| "Unknown".to_string());
    Some(AuthEvent {
        timestamp: format_epoch(epoch),
        source_ip,
        username: target.to_string(),
        actor,
        outcome: "activity".to_string(),
        category: category.to_string(),
        action,
        platform: "Linux".to_string(),
        source_file: source_file.to_string(),
        event_id: None,
        lab: None,
        epoch: Some(epoch),
    })
}

fn parse_key_values(input: &str) -> HashMap<String, String> {
    let mut values = parse_key_values_flat(input);
    if let Some(message) = values.get("msg") {
        if message.contains('=') && !message.starts_with("audit(") {
            values.extend(parse_key_values_flat(message));
        }
    }
    values
}

fn parse_key_values_flat(input: &str) -> HashMap<String, String> {
    let mut values = HashMap::new();
    let mut chars = input.chars().peekable();
    while chars.peek().is_some() {
        while chars.peek().is_some_and(|ch| ch.is_whitespace()) {
            chars.next();
        }
        let mut key = String::new();
        while let Some(character) = chars.peek().copied() {
            if character == '=' || character.is_whitespace() {
                break;
            }
            key.push(chars.next().unwrap_or_default());
        }
        if key.is_empty() {
            chars.next();
            continue;
        }
        if chars.peek() != Some(&'=') {
            continue;
        }
        chars.next();
        let value: String = if matches!(chars.peek(), Some('\'') | Some('"')) {
            let quote = chars.next().unwrap_or_default();
            chars.by_ref().take_while(|ch| *ch != quote).collect()
        } else {
            chars
                .by_ref()
                .take_while(|ch| !ch.is_whitespace())
                .collect()
        };
        values.insert(key, value);
    }

    values
}

fn parse_audit_epoch(line: &str) -> Option<i64> {
    let start = line.find("audit(")? + "audit(".len();
    let timestamp = line[start..].split(')').next()?;
    timestamp.split(':').next()?.split('.').next()?.parse().ok()
}

fn looks_like_supported_linux_event(line: &str) -> bool {
    line.contains("Failed password for ")
        || line.contains("Accepted password for ")
        || line.contains("Accepted publickey for ")
        || line.contains("sudo:") && line.contains("COMMAND=")
        || [
            "ADD_USER",
            "DEL_USER",
            "ADD_GROUP",
            "DEL_GROUP",
            "USER_CHAUTHTOK",
        ]
        .iter()
        .any(|kind| line.contains(&format!("type={kind}")))
}

fn parse_syslog_time(line: &str, year: i32) -> Option<(String, i64)> {
    let mut parts = line.split_whitespace();
    let month = month_number(parts.next()?)?;
    let day: u32 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    let mut clock = time.split(':');
    let hour: u32 = clock.next()?.parse().ok()?;
    let minute: u32 = clock.next()?.parse().ok()?;
    let second: u32 = clock.next()?.parse().ok()?;
    if day == 0 || day > days_in_month(year, month)? || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some((
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"),
        civil_to_days(year, month, day) * 86_400 + (hour * 3600 + minute * 60 + second) as i64,
    ))
}

fn parse_evtx_record(xml: &str, source_file: &str) -> Result<Option<AuthEvent>, ()> {
    let document = roxmltree::Document::parse(xml).map_err(|_| ())?;
    let event_id = document
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "EventID")
        .and_then(|node| node.text())
        .and_then(|value| value.parse::<u32>().ok());
    let provider = document
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "Provider")
        .and_then(|node| node.attribute("Name"))
        .unwrap_or("");
    let authlens_live = provider == "AuthLens-LiveLab";
    let Some(event_id) = event_id.filter(|id| {
        matches!(
            *id,
            4624 | 4625
                | 4672
                | 4698
                | 4720
                | 4722
                | 4724
                | 4725
                | 4728
                | 4732
                | 4756
                | 1100
                | 1102
                | 4719
        ) || (authlens_live && matches!(*id, 1000 | 1001 | 1002 | 1003 | 1004))
    }) else {
        return Ok(None);
    };

    let fields: HashMap<&str, &str> = document
        .descendants()
        .filter(|node| node.is_element() && node.tag_name().name() == "Data")
        .filter_map(|node| Some((node.attribute("Name")?, node.text()?)))
        .collect();
    let get = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| fields.get(key).copied())
            .filter(|value| !value.trim().is_empty() && *value != "-")
    };
    let timestamp = document
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "TimeCreated")
        .and_then(|node| node.attribute("SystemTime"))
        .unwrap_or("Unknown time");
    let epoch = parse_iso_time(timestamp);
    let source_ip = get(&["IpAddress", "SourceAddress"]).unwrap_or("Unknown");
    let ssh_action = get(&["Action"]).unwrap_or_default();
    let linux_ssh = authlens_live
        && event_id == 1003
        && matches!(ssh_action, "ssh_login_failed" | "ssh_login_succeeded");
    let (category, action, target, actor, outcome) = match event_id {
        1000 if authlens_live => (
            "network_activity",
            "TCP connection observed",
            get(&["DestinationPort"]),
            None,
            "activity",
        ),
        1001 if authlens_live => {
            let event_action = get(&["Action"]).unwrap_or("");
            let category = if matches!(event_action, "login_failed" | "login_success") {
                "authentication"
            } else {
                "network_activity"
            };
            let outcome = match event_action {
                "login_failed" => "failed",
                "login_success" => "success",
                _ => "activity",
            };
            (
                category,
                "HTTP request observed",
                get(&["Target"]),
                get(&["Actor"]),
                outcome,
            )
        }
        1002 if authlens_live => (
            "network_activity",
            "ICMP packet observed",
            get(&["Target"]),
            None,
            "activity",
        ),
        1003 if linux_ssh => (
            "host_activity",
            "SSH sign-in observed",
            get(&["Actor"]),
            get(&["Actor"]),
            if ssh_action == "ssh_login_failed" {
                "failed"
            } else {
                "success"
            },
        ),
        1003 if authlens_live => (
            "host_activity",
            "Windows host event observed",
            get(&["Target"]),
            get(&["Actor"]),
            "activity",
        ),
        1004 if authlens_live => (
            "network_activity",
            if get(&["EventType"]) == Some("DNS query") {
                "DNS query observed"
            } else {
                "Network flow observed"
            },
            get(&["Target"]),
            None,
            "activity",
        ),
        4698 => (
            "persistence",
            "Windows scheduled task created",
            get(&["TaskName"]),
            get(&["SubjectUserName"]),
            "activity",
        ),
        1102 => (
            "host_activity",
            "Windows Security event log cleared",
            get(&["SubjectUserName"]).or(Some("Security log")),
            get(&["SubjectUserName"]),
            "activity",
        ),
        1100 => (
            "host_activity",
            "Windows Event Log service shut down",
            Some("Windows Event Log"),
            None,
            "activity",
        ),
        4719 => (
            "host_activity",
            "Windows audit policy changed",
            Some("Windows audit policy"),
            get(&["SubjectUserName"]),
            "activity",
        ),
        4624 => (
            "authentication",
            "Successful sign-in",
            get(&["TargetUserName", "SubjectUserName"]),
            None,
            "success",
        ),
        4625 => (
            "authentication",
            "Failed sign-in",
            get(&["TargetUserName", "SubjectUserName"]),
            None,
            "failed",
        ),
        4672 => (
            "privilege",
            "Special privileges assigned to logon",
            get(&["SubjectUserName"]),
            get(&["SubjectUserName"]),
            "activity",
        ),
        4720 => (
            "account_change",
            "Windows user account created",
            get(&["TargetUserName"]),
            get(&["SubjectUserName"]),
            "activity",
        ),
        4722 => (
            "account_change",
            "Windows user account enabled",
            get(&["TargetUserName"]),
            get(&["SubjectUserName"]),
            "activity",
        ),
        4724 => (
            "account_change",
            "Windows password reset attempted",
            get(&["TargetUserName"]),
            get(&["SubjectUserName"]),
            "activity",
        ),
        4725 => (
            "account_change",
            "Windows user account disabled",
            get(&["TargetUserName"]),
            get(&["SubjectUserName"]),
            "activity",
        ),
        4728 => (
            "account_change",
            "Member added to Windows global group",
            get(&["MemberName", "TargetUserName", "MemberSid"]),
            get(&["SubjectUserName"]),
            "activity",
        ),
        4732 => (
            "account_change",
            "Member added to Windows local group",
            get(&["MemberName", "TargetUserName", "MemberSid"]),
            get(&["SubjectUserName"]),
            "activity",
        ),
        4756 => (
            "account_change",
            "Member added to Windows universal group",
            get(&["MemberName", "TargetUserName", "MemberSid"]),
            get(&["SubjectUserName"]),
            "activity",
        ),
        _ => return Ok(None),
    };
    let action = match event_id {
        1000 if authlens_live => {
            format!("TCP connection: {}", get(&["Detail"]).unwrap_or("Unknown"))
        }
        1001 if authlens_live => {
            let kind = get(&["Action"]).unwrap_or("request").replace('_', " ");
            let reason = get(&["Reason"])
                .map(|reason| format!(" — {reason}"))
                .unwrap_or_default();
            format!(
                "HTTP {kind}: {} ({}){reason}",
                get(&["Detail"]).unwrap_or("Unknown"),
                get(&["ResponseStatus"]).unwrap_or("unknown status")
            )
        }
        1002 if authlens_live => format!(
            "ICMP {}: {} ({})",
            get(&["Outcome"]).unwrap_or("observed"),
            get(&["Detail"]).unwrap_or("Unknown"),
            get(&["Reason"]).unwrap_or("unknown result")
        ),
        1003 if linux_ssh => format!(
            "{} on {} ({})",
            get(&["Detail"]).unwrap_or("SSH sign-in"),
            get(&["Target"]).unwrap_or("unknown endpoint"),
            get(&["Reason"]).unwrap_or("legacy syslog"),
        ),
        1003 if authlens_live => format!(
            "Windows host signal: {} ({}; channel {}; Event {}, record {})",
            get(&["Action"]).unwrap_or("Unknown"),
            get(&["Detail"]).unwrap_or("Unknown"),
            get(&["HostChannel"]).unwrap_or("unknown channel"),
            get(&["HostEventId"]).unwrap_or("unknown"),
            get(&["HostRecordId"]).unwrap_or("unknown")
        ),
        1004 if authlens_live => format!(
            "{}: {}{}{}",
            get(&["EventType"]).unwrap_or("Network event"),
            get(&["Detail"]).unwrap_or("Unknown"),
            get(&["SourcePort"])
                .map(|port| format!(" (source port {port})"))
                .unwrap_or_default(),
            get(&["BytesSent"])
                .zip(get(&["BytesReceived"]))
                .map(|(sent, received)| format!(" · {sent} bytes sent, {received} received"))
                .unwrap_or_default()
        ),
        4698 => format!(
            "Windows scheduled task created: {}",
            get(&["TaskName"]).unwrap_or("Unknown")
        ),
        1102 => "Windows Security event log cleared".to_string(),
        1100 => "Windows Event Log service shut down".to_string(),
        4719 => "Windows audit policy changed".to_string(),
        4672 => format!(
            "Special privileges assigned: {}",
            get(&["PrivilegeList"]).unwrap_or("Unknown")
        ),
        4728 => format!(
            "Member added to global group {}",
            get(&["TargetUserName"]).unwrap_or("Unknown")
        ),
        4732 => format!(
            "Member added to local group {}",
            get(&["TargetUserName"]).unwrap_or("Unknown")
        ),
        4756 => format!(
            "Member added to universal group {}",
            get(&["TargetUserName"]).unwrap_or("Unknown")
        ),
        _ => action.to_string(),
    };
    let lab = authlens_live.then(|| LabObservation {
        at_ms: parse_iso_millis(timestamp),
        kind: match event_id {
            1000 => "connection",
            1001 => "http",
            1002 => "icmp",
            1003 => "host",
            1004 if get(&["EventType"]) == Some("DNS query") => "dns",
            1004 => "network",
            _ => "unknown",
        }
        .to_string(),
        detail: get(&["Detail"]).unwrap_or("").to_string(),
        port: get(&["DestinationPort"]).and_then(|value| value.parse().ok()),
        status: get(&["ResponseStatus"]).and_then(|value| value.parse().ok()),
        action: get(&["Action"]).map(str::to_string),
        actor: get(&["Actor"]).map(str::to_string),
        target: get(&["Target"]).map(str::to_string),
        user_agent: get(&["UserAgent"]).map(str::to_string),
        sequence: get(&["EventSequence"]).and_then(|value| value.parse().ok()),
        monitor_session_id: get(&["MonitorSessionId"]).map(str::to_string),
        received_at_ms: get(&["ReceivedAtMs"]).and_then(|value| value.parse().ok()),
        server_time_ms: get(&["ServerTimeMs"]).and_then(|value| value.parse().ok()),
        session_ref: get(&["SessionRef"]).map(str::to_string),
        actor_role: get(&["ActorRole"]).map(str::to_string),
        sensor_session_id: get(&["SensorSessionId"]).map(str::to_string),
        sensor_sequence: get(&["SensorSequence"]).and_then(|value| value.parse().ok()),
        amount_minor: get(&["AmountMinor"]).and_then(|value| value.parse().ok()),
        record_count: get(&["RecordCount"]).and_then(|value| value.parse().ok()),
        credential_pair_ref: get(&["CredentialPairRef"]).map(str::to_string),
        request_duration_ms: get(&["RequestDurationMs"]).and_then(|value| value.parse().ok()),
        destination_ip: get(&["DestinationAddress"]).map(str::to_string),
        protocol: get(&["Protocol"]).map(str::to_string),
        direction: get(&["FlowDirection"]).map(str::to_string),
        dns_query: get(&["DnsQuery"]).map(str::to_string),
        dns_type: get(&["DnsRecordType"]).map(str::to_string),
        bytes_sent: get(&["BytesSent"]).and_then(|value| value.parse().ok()),
        sql_injection_signal: get(&["SqlInjectionSignal"]) == Some("true"),
        cookie_anomaly: get(&["CookieAnomaly"]) == Some("true"),
        role_change_attempt: get(&["RoleChangeAttempt"]) == Some("true"),
        events_outside_retention: get(&["EventsOutsideRetention"])
            .and_then(|value| value.parse().ok()),
        sensor_sequence_gaps: get(&["SensorSequenceGaps"]).and_then(|value| value.parse().ok()),
    });
    Ok(Some(AuthEvent {
        timestamp: timestamp.to_string(),
        source_ip: source_ip.to_string(),
        username: target.unwrap_or("Unknown").to_string(),
        actor: actor.map(str::to_string),
        outcome: outcome.to_string(),
        category: category.to_string(),
        action,
        platform: if linux_ssh { "Linux" } else { "Windows" }.to_string(),
        source_file: source_file.to_string(),
        event_id: Some(event_id),
        lab,
        epoch,
    }))
}

fn make_report(
    mut events: Vec<AuthEvent>,
    source_files: Vec<String>,
    skipped_lines: usize,
    truncated: bool,
) -> Result<JsValue, JsValue> {
    events.sort_by(|a, b| {
        a.epoch
            .cmp(&b.epoch)
            .then_with(|| a.timestamp.cmp(&b.timestamp))
    });
    let parsed_lines = events.len();
    let mut alerts = detect(&events);
    alerts.extend(detect_live_lab(&events));
    let severity_rank = |severity: &str| match severity {
        "High" => 0,
        "Medium" => 1,
        _ => 2,
    };
    alerts.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| a.first_seen.cmp(&b.first_seen))
    });
    let findings_truncated = alerts.len() > MAX_FINDINGS;
    alerts.truncate(MAX_FINDINGS);
    serde_wasm_bindgen::to_value(&Report {
        events,
        alerts,
        source_files,
        parsed_lines,
        skipped_lines,
        truncated,
        findings_truncated,
    })
    .map_err(|error| JsValue::from_str(&format!("Could not format analysis results: {error}")))
}

fn detect(events: &[AuthEvent]) -> Vec<Alert> {
    let mut by_account: BTreeMap<(&str, &str), Vec<&AuthEvent>> = BTreeMap::new();
    let mut by_source: BTreeMap<&str, Vec<&AuthEvent>> = BTreeMap::new();
    for event in events {
        if event.category == "authentication"
            && event.lab.is_none()
            && event.outcome == "failed"
            && event.source_ip != "Unknown"
            && event.epoch.is_some()
        {
            by_account
                .entry((&event.source_ip, &event.username))
                .or_default()
                .push(event);
            by_source.entry(&event.source_ip).or_default().push(event);
        }
    }

    let mut alerts = Vec::new();
    for ((source_ip, username), failures) in &by_account {
        if let Some(window) = first_window(failures, BRUTE_FORCE_COUNT, TEN_MINUTES) {
            alerts.push(Alert {
                id: format!("brute-{source_ip}-{username}"),
                title: "Repeated login failures".to_string(),
                severity: "High".to_string(),
                description: format!(
                    "{} failed sign-ins targeted {username} from {source_ip} within 10 minutes.",
                    window.len()
                ),
                source_ip: (*source_ip).to_string(),
                username: Some((*username).to_string()),
                actor: None,
                source_files: source_files_for(window.iter().copied()),
                count: window.len(),
                first_seen: window
                    .first()
                    .map(|event| event.timestamp.clone())
                    .unwrap_or_default(),
                last_seen: window
                    .last()
                    .map(|event| event.timestamp.clone())
                    .unwrap_or_default(),
                technique: "T1110".to_string(),
                technique_name: "Brute Force".to_string(),
            });
        }
    }

    for (source_ip, failures) in &by_source {
        if let Some(window) = first_spray_window(failures) {
            let accounts: HashSet<&str> =
                window.iter().map(|event| event.username.as_str()).collect();
            alerts.push(Alert {
                id: format!("spray-{source_ip}"),
                title: "Possible password spray".to_string(),
                severity: "High".to_string(),
                description: format!(
                    "{} failed sign-ins touched {} accounts from {source_ip} within 10 minutes.",
                    window.len(),
                    accounts.len()
                ),
                source_ip: (*source_ip).to_string(),
                username: None,
                actor: None,
                source_files: source_files_for(window.iter().copied()),
                count: window.len(),
                first_seen: window
                    .first()
                    .map(|event| event.timestamp.clone())
                    .unwrap_or_default(),
                last_seen: window
                    .last()
                    .map(|event| event.timestamp.clone())
                    .unwrap_or_default(),
                technique: "T1110.003".to_string(),
                technique_name: "Password Spraying".to_string(),
            });
        }
    }

    for ((source_ip, username), failures) in &by_account {
        let success = events.iter().find(|event| {
            event.category == "authentication"
                && event.lab.is_none()
                && event.outcome == "success"
                && event.source_ip == *source_ip
                && event.username == *username
                && event.epoch.is_some_and(|success_time| {
                    failures.iter().any(|failure| {
                        failure.epoch.is_some_and(|failed_time| {
                            failed_time <= success_time
                                && success_time - failed_time <= THIRTY_MINUTES
                        })
                    })
                })
        });
        if let Some(success) = success {
            let related_failures: Vec<_> = failures
                .iter()
                .filter(|failure| {
                    failure.epoch.is_some_and(|failed_time| {
                        success.epoch.is_some_and(|success_time| {
                            failed_time <= success_time
                                && success_time - failed_time <= THIRTY_MINUTES
                        })
                    })
                })
                .collect();
            alerts.push(Alert {
                id: format!("success-after-failures-{source_ip}-{username}"),
                title: "Successful login after failures".to_string(),
                severity: "Medium".to_string(),
                description: format!("A successful sign-in for {username} from {source_ip} followed one or more failures within 30 minutes."),
                source_ip: (*source_ip).to_string(),
                username: Some((*username).to_string()),
                actor: None,
                source_files: source_files_for(
                    related_failures
                        .iter()
                        .map(|event| **event)
                        .chain(std::iter::once(success)),
                ),
                count: related_failures.len(),
                first_seen: related_failures.first().map(|event| event.timestamp.clone()).unwrap_or_default(),
                last_seen: success.timestamp.clone(),
                technique: "T1110".to_string(),
                technique_name: "Brute Force".to_string(),
            });
        }
    }

    for (index, event) in events.iter().enumerate().filter(|(_, event)| {
        event.category == "account_change"
            && event.outcome == "activity"
            && !event.action.starts_with("Attempted:")
            && (event.action.ends_with("user account created")
                || event.action.ends_with("group created")
                || event.action.starts_with("Member added to "))
    }) {
        let (technique, technique_name) = if event.action.starts_with("Member added to ") {
            ("T1098.007", "Additional Local or Domain Groups")
        } else if event.action.ends_with("user account created") {
            ("T1136.001", "Create Account: Local Account")
        } else {
            ("", "Account management activity")
        };
        let actor_text = event
            .actor
            .as_deref()
            .map(|actor| format!(" by {actor}"))
            .unwrap_or_default();
        alerts.push(Alert {
            id: format!("account-change-{index}"),
            title: event.action.clone(),
            severity: "Info".to_string(),
            description: format!(
                "{}{} was observed in {}.",
                event.action, actor_text, event.source_file
            ),
            source_ip: event.source_ip.clone(),
            username: Some(event.username.clone()),
            actor: event.actor.clone(),
            source_files: vec![event.source_file.clone()],
            count: 1,
            first_seen: event.timestamp.clone(),
            last_seen: event.timestamp.clone(),
            technique: technique.to_string(),
            technique_name: technique_name.to_string(),
        });
    }
    for (index, event) in events.iter().enumerate().filter(|(_, event)| {
        matches!(event.event_id, Some(4698 | 1100 | 1102 | 4719)) && event.outcome == "activity"
    }) {
        let (technique, technique_name, severity) = match event.event_id {
            Some(4698) => ("T1053.005", "Scheduled Task/Job: Scheduled Task", "Medium"),
            Some(1102) => ("T1685.005", "Clear Windows Event Logs", "High"),
            Some(1100 | 4719) => ("T1685.001", "Disable or Modify Windows Event Log", "High"),
            _ => ("", "Windows host event", "Info"),
        };
        alerts.push(Alert {
            id: format!("windows-host-event-{index}"),
            title: event.action.clone(),
            severity: severity.to_string(),
            description: format!("{} was observed in {}.", event.action, event.source_file),
            source_ip: event.source_ip.clone(),
            username: Some(event.username.clone()),
            actor: event.actor.clone(),
            source_files: vec![event.source_file.clone()],
            count: 1,
            first_seen: event.timestamp.clone(),
            last_seen: event.timestamp.clone(),
            technique: technique.to_string(),
            technique_name: technique_name.to_string(),
        });
    }
    alerts
}

fn detect_live_lab(events: &[AuthEvent]) -> Vec<Alert> {
    let mut alerts = detect_global_live_lab(events);
    alerts.extend(detect_lab_activity(events));
    alerts.extend(detect_extended_live_lab(events));
    let mut by_source: BTreeMap<&str, Vec<&AuthEvent>> = BTreeMap::new();
    for event in events {
        if event.lab.is_some() && event.epoch.is_some() {
            by_source
                .entry(event.source_ip.as_str())
                .or_default()
                .push(event);
        }
    }
    for (source, source_events) in by_source {
        if source == "Unknown" {
            continue;
        }

        let mut scan: Option<(i64, Vec<&AuthEvent>, Vec<u16>)> = None;
        for anchor in source_events.iter().copied().filter(|event| {
            event
                .lab
                .as_ref()
                .is_some_and(|lab| lab.kind == "connection")
        }) {
            let Some(at_ms) = anchor.lab.as_ref().and_then(|lab| lab.at_ms) else {
                continue;
            };
            let window: Vec<_> = source_events
                .iter()
                .copied()
                .filter(|event| {
                    let Some(lab) = event.lab.as_ref() else {
                        return false;
                    };
                    lab.kind == "connection"
                        && lab
                            .at_ms
                            .is_some_and(|time| time <= at_ms && at_ms - time <= 30_000)
                })
                .collect();
            let mut ports: Vec<_> = window
                .iter()
                .filter_map(|event| event.lab.as_ref()?.port)
                .collect();
            ports.sort_unstable();
            ports.dedup();
            if ports.len() >= 4
                && scan
                    .as_ref()
                    .is_none_or(|(seen_at, _, _)| at_ms >= *seen_at)
            {
                scan = Some((at_ms, window, ports));
            }
        }
        if let Some((_, window, ports)) = scan {
            let count = ports.len();
            alerts.push(live_alert(
                format!("live-scan-{source}"),
                "Possible TCP connect scan",
                "Medium",
                format!("{count} distinct lab ports in 30 seconds: {ports:?}"),
                source,
                None,
                None,
                &window,
                count,
                "T1046",
                "Network Service Discovery",
            ));
        }

        let mut blocked_echoes: Option<(i64, Vec<&AuthEvent>)> = None;
        for anchor in source_events.iter().copied().filter(|event| {
            event.lab.as_ref().is_some_and(|lab| {
                lab.kind == "icmp" && lab.action.as_deref() == Some("icmp_echo_request_blocked")
            })
        }) {
            let Some(at_ms) = anchor.lab.as_ref().and_then(|lab| lab.at_ms) else {
                continue;
            };
            let window: Vec<_> = source_events
                .iter()
                .copied()
                .filter(|event| {
                    let Some(lab) = event.lab.as_ref() else {
                        return false;
                    };
                    lab.kind == "icmp"
                        && lab.action.as_deref() == Some("icmp_echo_request_blocked")
                        && lab
                            .at_ms
                            .is_some_and(|time| time <= at_ms && at_ms - time <= 10_000)
                })
                .collect();
            if window.len() >= 5
                && blocked_echoes
                    .as_ref()
                    .is_none_or(|(seen_at, _)| at_ms >= *seen_at)
            {
                blocked_echoes = Some((at_ms, window));
            }
        }
        if let Some((_, window)) = blocked_echoes {
            let count = window.len();
            alerts.push(live_alert(
                format!("live-icmp-{source}"),
                "Repeated blocked ICMP echo requests",
                "Medium",
                format!("{count} echo requests dropped by Windows Firewall in 10 seconds"),
                source,
                None,
                None,
                &window,
                count,
                "T1018",
                "Remote System Discovery",
            ));
        }

        let http_events: Vec<_> = source_events
            .iter()
            .copied()
            .filter(|event| event.lab.as_ref().is_some_and(|lab| lab.kind == "http"))
            .collect();
        let mut rapid: Option<(i64, Vec<&AuthEvent>)> = None;
        let mut recon: Option<(i64, Vec<&AuthEvent>, usize, Vec<String>)> = None;
        let mut enumeration: Option<(i64, Vec<&AuthEvent>, HashSet<String>)> = None;
        for anchor in http_events.iter().copied() {
            let Some(at_ms) = anchor.lab.as_ref().and_then(|lab| lab.at_ms) else {
                continue;
            };
            let recent: Vec<_> = http_events
                .iter()
                .copied()
                .filter(|event| {
                    event
                        .lab
                        .as_ref()
                        .and_then(|lab| lab.at_ms)
                        .is_some_and(|time| time <= at_ms && at_ms - time <= 10_000)
                })
                .collect();
            if recent.len() >= 12 && rapid.as_ref().is_none_or(|(seen_at, _)| at_ms >= *seen_at) {
                rapid = Some((at_ms, recent.clone()));
            }

            if recent.len() >= 12 {
                let paths = probe_paths(&recent);
                let methods: HashSet<_> = recent
                    .iter()
                    .filter_map(|event| {
                        let lab = event.lab.as_ref()?;
                        (lab.status == Some(405))
                            .then(|| {
                                lab.detail
                                    .split_once(' ')
                                    .map(|(method, _)| method.to_string())
                            })
                            .flatten()
                    })
                    .collect();
                if (paths.len() >= 6 || methods.len() >= 2)
                    && recon.as_ref().is_none_or(|(seen_at, ..)| at_ms >= *seen_at)
                {
                    recon = Some((at_ms, recent, paths.len(), methods.into_iter().collect()));
                }
            }

            let minute_window: Vec<_> = http_events
                .iter()
                .copied()
                .filter(|event| {
                    event
                        .lab
                        .as_ref()
                        .and_then(|lab| lab.at_ms)
                        .is_some_and(|time| time <= at_ms && at_ms - time <= 60_000)
                })
                .collect();
            let paths = probe_paths(&minute_window);
            if paths.len() >= 6
                && enumeration
                    .as_ref()
                    .is_none_or(|(seen_at, ..)| at_ms >= *seen_at)
            {
                enumeration = Some((at_ms, minute_window, paths));
            }
        }

        if let Some((_, window)) = rapid {
            let count = window.len();
            alerts.push(live_alert(
                format!("live-http-burst-{source}"),
                "Rapid web probing",
                "Medium",
                format!("{count} HTTP requests in 10 seconds"),
                source,
                None,
                None,
                &window,
                count,
                "T1595",
                "Active Scanning",
            ));
        }
        if let Some((_, window, path_count, methods)) = recon {
            let count = window.len();
            alerts.push(live_alert(
                format!("live-web-recon-{source}"),
                "Possible web reconnaissance burst",
                "High",
                format!(
                    "{count} requests in 10 seconds; {path_count} distinct missing or login-gated paths; methods rejected with 405: {}",
                    if methods.is_empty() { "none".to_string() } else { methods.join(", ") }
                ),
                source,
                None,
                None,
                &window,
                count,
                "T1595.003",
                "Wordlist Scanning",
            ));
        }
        if let Some((_, window, paths)) = enumeration {
            let count = paths.len();
            alerts.push(live_alert(
                format!("live-path-enum-{source}"),
                "Possible web path enumeration",
                "Medium",
                format!("{count} distinct missing or login-gated paths in 60 seconds"),
                source,
                None,
                None,
                &window,
                count,
                "T1595.003",
                "Wordlist Scanning",
            ));
        }

        let mut latest_cookie_events: Option<Vec<&AuthEvent>> = None;
        for anchor in http_events.iter().copied().filter(|event| {
            event.lab.as_ref().is_some_and(|lab| {
                lab.cookie_anomaly || lab.action.as_deref() == Some("session_cookie_tampering")
            })
        }) {
            let Some(at_ms) = anchor.lab.as_ref().and_then(|lab| lab.at_ms) else {
                continue;
            };
            let window: Vec<_> = http_events
                .iter()
                .copied()
                .filter(|event| {
                    event.lab.as_ref().is_some_and(|lab| {
                        (lab.cookie_anomaly
                            || lab.action.as_deref() == Some("session_cookie_tampering"))
                            && lab
                                .at_ms
                                .is_some_and(|time| time <= at_ms && at_ms - time <= 300_000)
                    })
                })
                .collect();
            latest_cookie_events = Some(window);
        }
        let cookie_events = latest_cookie_events.unwrap_or_default();
        if !cookie_events.is_empty() {
            alerts.push(live_alert(
                format!("live-cookie-tampering-{source}"),
                "Possible session-cookie tampering",
                "Medium",
                format!(
                    "{} request(s) carried an invalid session or unexpected privileged cookie; values were withheld",
                    cookie_events.len()
                ),
                source,
                None,
                None,
                &cookie_events,
                cookie_events.len(),
                "",
                "Session-cookie anomaly",
            ));
        }

        let mut latest_boundary: Option<Vec<&AuthEvent>> = None;
        for anchor in http_events.iter().copied() {
            let Some(at_ms) = anchor.lab.as_ref().and_then(|lab| lab.at_ms) else {
                continue;
            };
            let window: Vec<_> = http_events
                .iter()
                .copied()
                .filter(|event| {
                    let Some(lab) = event.lab.as_ref() else {
                        return false;
                    };
                    let role_attempt = lab.role_change_attempt
                        || lab.action.as_deref() == Some("role_change_attempt");
                    let denied_admin = lab.status == Some(403)
                        && lab
                            .detail
                            .split_once(' ')
                            .is_some_and(|(_, path)| path.starts_with("/admin"));
                    (role_attempt || denied_admin)
                        && lab
                            .at_ms
                            .is_some_and(|time| time <= at_ms && at_ms - time <= 60_000)
                })
                .collect();
            let role_count = window
                .iter()
                .filter(|event| {
                    event.lab.as_ref().is_some_and(|lab| {
                        lab.role_change_attempt
                            || lab.action.as_deref() == Some("role_change_attempt")
                    })
                })
                .count();
            let denied_paths: HashSet<_> = window
                .iter()
                .filter_map(|event| {
                    let lab = event.lab.as_ref()?;
                    (lab.status == Some(403))
                        .then(|| {
                            lab.detail
                                .split_once(' ')
                                .map(|(_, path)| path)
                                .filter(|path| path.starts_with("/admin"))
                        })
                        .flatten()
                })
                .collect();
            let denied_count = window
                .iter()
                .filter(|event| {
                    event.lab.as_ref().is_some_and(|lab| {
                        lab.status == Some(403)
                            && lab
                                .detail
                                .split_once(' ')
                                .is_some_and(|(_, path)| path.starts_with("/admin"))
                    })
                })
                .count();
            if role_count > 0 || denied_count >= 3 || denied_paths.len() >= 2 {
                latest_boundary = Some(window);
            }
        }
        let boundary_events = latest_boundary.unwrap_or_default();
        let role_attempts = boundary_events
            .iter()
            .filter(|event| {
                event.lab.as_ref().is_some_and(|lab| {
                    lab.role_change_attempt || lab.action.as_deref() == Some("role_change_attempt")
                })
            })
            .count();
        let denied_paths: HashSet<_> = boundary_events
            .iter()
            .filter_map(|event| {
                let lab = event.lab.as_ref()?;
                (lab.status == Some(403))
                    .then(|| lab.detail.split_once(' ').map(|(_, path)| path))
                    .flatten()
            })
            .collect();
        let denied_count = boundary_events
            .iter()
            .filter(|event| {
                event.lab.as_ref().is_some_and(|lab| {
                    lab.status == Some(403)
                        && lab
                            .detail
                            .split_once(' ')
                            .is_some_and(|(_, path)| path.starts_with("/admin"))
                })
            })
            .count();
        if role_attempts > 0 || denied_count >= 3 || denied_paths.len() >= 2 {
            alerts.push(live_alert(
                format!("live-privilege-boundary-{source}"),
                "Denied privilege-boundary probe",
                "Medium",
                format!(
                    "{role_attempts} privileged-role field attempt(s); {denied_count} denied admin route request(s) across {} path(s)",
                    denied_paths.len()
                ),
                source,
                None,
                None,
                &boundary_events,
                boundary_events.len(),
                "",
                "Access-control activity",
            ));
        }

        let mut account_events: BTreeMap<&str, Vec<&AuthEvent>> = BTreeMap::new();
        for event in http_events.iter().copied().filter(|event| {
            event.lab.as_ref().is_some_and(|lab| {
                lab.actor_role.as_deref() == Some("customer")
                    && lab.detail.starts_with("GET /accounts/")
                    && account_id_from_detail(&lab.detail).is_some()
            })
        }) {
            let actor = event
                .lab
                .as_ref()
                .and_then(|lab| lab.actor.as_deref())
                .unwrap_or("unknown");
            account_events.entry(actor).or_default().push(event);
        }
        for (actor, actor_events) in account_events {
            let mut latest: Option<(Vec<&AuthEvent>, Vec<u64>)> = None;
            for anchor in actor_events.iter().copied() {
                let Some(at_ms) = anchor.lab.as_ref().and_then(|lab| lab.at_ms) else {
                    continue;
                };
                let window: Vec<_> = actor_events
                    .iter()
                    .copied()
                    .filter(|event| {
                        event
                            .lab
                            .as_ref()
                            .and_then(|lab| lab.at_ms)
                            .is_some_and(|time| time <= at_ms && at_ms - time <= 60_000)
                    })
                    .collect();
                let mut ids: Vec<_> = window
                    .iter()
                    .filter_map(|event| account_id_from_detail(&event.lab.as_ref()?.detail))
                    .collect();
                ids.sort_unstable();
                ids.dedup();
                if ids.len() >= 3
                    && ids
                        .windows(3)
                        .any(|ids| ids[1] == ids[0] + 1 && ids[2] == ids[1] + 1)
                {
                    latest = Some((window, ids));
                }
            }
            if let Some((window, ids)) = latest {
                let displayed: Vec<_> = ids.iter().map(u64::to_string).collect();
                alerts.push(live_alert(
                    format!("live-object-id-enum-{source}-{actor}"),
                    "Possible object-ID enumeration",
                    "Medium",
                    format!(
                        "Customer {actor} requested {} distinct sequential account IDs: {}",
                        ids.len(),
                        displayed.join(", ")
                    ),
                    source,
                    None,
                    Some(actor.to_string()),
                    &window,
                    ids.len(),
                    "",
                    "Object-ID Enumeration",
                ));
            }
        }

        let mut login_failure_finding: Option<(i64, Vec<&AuthEvent>, &str)> = None;
        let mut login_followup: Option<(i64, Vec<&AuthEvent>, &str)> = None;
        for anchor in http_events.iter().copied().filter(|event| {
            event.lab.as_ref().is_some_and(|lab| {
                matches!(
                    lab.action.as_deref(),
                    Some("login_failed" | "login_success")
                )
            })
        }) {
            let Some(at_ms) = anchor.lab.as_ref().and_then(|lab| lab.at_ms) else {
                continue;
            };
            let failures: Vec<_> = http_events
                .iter()
                .copied()
                .filter(|event| {
                    let Some(lab) = event.lab.as_ref() else {
                        return false;
                    };
                    lab.detail == "POST /login"
                        && lab.status == Some(401)
                        && lab.action.as_deref() == Some("login_failed")
                        && lab
                            .at_ms
                            .is_some_and(|time| time <= at_ms && at_ms - time <= 600_000)
                })
                .collect();
            if failures.len() < 5 {
                continue;
            }
            let action = anchor
                .lab
                .as_ref()
                .and_then(|lab| lab.action.as_deref())
                .unwrap_or("");
            if action == "login_failed"
                && login_failure_finding
                    .as_ref()
                    .is_none_or(|(seen_at, ..)| at_ms >= *seen_at)
            {
                let account = anchor
                    .lab
                    .as_ref()
                    .and_then(|lab| lab.actor.as_deref())
                    .unwrap_or("unknown");
                login_failure_finding = Some((at_ms, failures, account));
            } else if action == "login_success"
                && login_followup
                    .as_ref()
                    .is_none_or(|(seen_at, ..)| at_ms >= *seen_at)
            {
                let mut related = failures;
                related.push(anchor);
                let account = anchor
                    .lab
                    .as_ref()
                    .and_then(|lab| lab.actor.as_deref())
                    .unwrap_or("unknown");
                login_followup = Some((at_ms, related, account));
            }
        }
        if let Some((_, window, latest_account)) = login_failure_finding {
            let count = window.len();
            alerts.push(live_alert(
                format!("live-bank-login-{source}"),
                "Repeated bank sign-in failures",
                "Medium",
                format!("{count} failed sign-ins from this observed source in 10 minutes; latest attempted account: {latest_account}"),
                source,
                None,
                Some(latest_account.to_string()),
                &window,
                count,
                "T1110.001",
                "Password Guessing",
            ));
        }
        if let Some((_, window, account)) = login_followup {
            let count = window.len();
            alerts.push(live_alert(
                format!("live-bank-followup-{source}"),
                "Bank sign-in after repeated failures",
                "High",
                format!(
                    "Account {account} signed in after {} failures from this observed source",
                    count.saturating_sub(1)
                ),
                source,
                Some(account.to_string()),
                Some(account.to_string()),
                &window,
                count,
                "T1078",
                "Valid Accounts",
            ));
        }

        let mut seen_access = HashSet::new();
        for event in http_events.iter().copied().filter(|event| {
            event
                .lab
                .as_ref()
                .is_some_and(|lab| lab.action.as_deref() == Some("cross_account_read"))
        }) {
            let lab = event.lab.as_ref().expect("filtered live event");
            let actor = lab.actor.as_deref().unwrap_or("unknown");
            let target = lab.target.as_deref().unwrap_or("unknown");
            let key = format!("{actor}:{target}");
            if seen_access.insert(key) {
                alerts.push(live_alert(
                    format!("live-cross-account-{source}-{actor}-{target}"),
                    "Cross-account statement access",
                    "High",
                    format!("{actor} read {target} despite different account ownership"),
                    source,
                    None,
                    Some(actor.to_string()),
                    &[event],
                    1,
                    "",
                    "Access-control activity",
                ));
            }
        }
    }
    alerts
}

fn detect_lab_activity(events: &[AuthEvent]) -> Vec<Alert> {
    let mut alerts = Vec::new();
    let mut by_source_actor: BTreeMap<(&str, &str), Vec<&AuthEvent>> = BTreeMap::new();
    let mut by_source: BTreeMap<&str, Vec<&AuthEvent>> = BTreeMap::new();
    for event in events {
        let Some(lab) = event.lab.as_ref() else {
            continue;
        };
        if lab.kind != "http" && lab.kind != "host" && lab.kind != "network" && lab.kind != "dns" {
            continue;
        }
        by_source
            .entry(event.source_ip.as_str())
            .or_default()
            .push(event);
        if let Some(actor) = lab.actor.as_deref() {
            by_source_actor
                .entry((event.source_ip.as_str(), actor))
                .or_default()
                .push(event);
        }
    }

    for (source, source_events) in &by_source {
        let latest_sql_time = source_events
            .iter()
            .filter_map(|event| {
                let lab = event.lab.as_ref()?;
                (lab.kind == "http" && lab.sql_injection_signal).then_some(lab.at_ms?)
            })
            .max();
        let sql_events: Vec<_> = latest_sql_time
            .map(|latest| {
                source_events
                    .iter()
                    .copied()
                    .filter(|event| {
                        event.lab.as_ref().is_some_and(|lab| {
                            lab.kind == "http"
                                && lab.sql_injection_signal
                                && lab
                                    .at_ms
                                    .is_some_and(|time| time <= latest && latest - time <= 600_000)
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        if !sql_events.is_empty() {
            let count = sql_events.len();
            alerts.push(live_alert(
                format!("live-sqli-{source}"),
                "Possible SQL injection probe",
                if count >= 3 { "High" } else { "Medium" },
                format!(
                    "{count} form submission(s) matched SQL injection patterns; submitted values were withheld"
                ),
                source,
                None,
                None,
                &sql_events,
                count,
                "T1190",
                "Exploit Public-Facing Application",
            ));
        }

        let mut host_by_action: BTreeMap<&str, Vec<&AuthEvent>> = BTreeMap::new();
        for event in source_events.iter().copied() {
            let Some(lab) = event.lab.as_ref() else {
                continue;
            };
            if lab.kind == "host" {
                if let Some(action) = lab.action.as_deref() {
                    host_by_action.entry(action).or_default().push(event);
                }
            }
        }
        for (action, action_events) in host_by_action {
            let Some(latest) = action_events
                .iter()
                .filter_map(|event| event.lab.as_ref()?.at_ms)
                .max()
            else {
                continue;
            };
            let window: Vec<_> = action_events
                .into_iter()
                .filter(|event| {
                    event.lab.as_ref().is_some_and(|lab| {
                        lab.at_ms
                            .is_some_and(|time| time <= latest && latest - time <= 600_000)
                    })
                })
                .collect();
            let (title, severity, default_technique, technique_name) = match action {
                "atomic_test_execution" => (
                    "Atomic Red Team test observed",
                    "Info",
                    "",
                    "Atomic Red Team test",
                ),
                "powershell_defense_evasion" => (
                    "Possible Defender configuration weakening",
                    "High",
                    "T1562.001",
                    "Impair Defenses: Disable or Modify Tools",
                ),
                "powershell_log_clear" | "windows_log_cleared" => (
                    "Windows event log clearing observed",
                    "High",
                    "T1685.005",
                    "Clear Windows Event Logs",
                ),
                "windows_eventlog_disabled" => (
                    "Windows Event Log configuration changed",
                    "High",
                    "T1685.001",
                    "Disable or Modify Windows Event Log",
                ),
                "windows_account_created" => (
                    "Windows account created",
                    "Medium",
                    "T1136.001",
                    "Create Local Account",
                ),
                "windows_privileged_group_member_added" => (
                    "Windows group membership changed",
                    "High",
                    "T1098.007",
                    "Additional Local or Domain Groups",
                ),
                "windows_scheduled_task_created" => (
                    "Windows scheduled task created",
                    "Medium",
                    "T1053.005",
                    "Scheduled Task/Job: Scheduled Task",
                ),
                _ => (
                    "Suspicious PowerShell behavior",
                    "Medium",
                    "T1059.001",
                    "PowerShell",
                ),
            };
            let technique = window
                .iter()
                .find_map(|event| event.lab.as_ref()?.target.as_deref())
                .filter(|value| value.starts_with('T'))
                .unwrap_or(default_technique);
            let count = window.len();
            let details = window
                .iter()
                .filter_map(|event| {
                    event
                        .lab
                        .as_ref()?
                        .detail
                        .strip_prefix("Windows PowerShell signal: ")
                })
                .collect::<HashSet<_>>();
            let summary = if details.is_empty() {
                format!(
                    "{count} Windows host event signal(s) observed; command and event message contents were withheld"
                )
            } else {
                format!(
                    "{count} Windows host event signal(s) observed ({}); command and event message contents were withheld",
                    details.into_iter().collect::<Vec<_>>().join(", ")
                )
            };
            alerts.push(live_alert(
                format!("live-host-{source}-{action}"),
                title,
                severity,
                summary,
                source,
                None,
                None,
                &window,
                count,
                technique,
                technique_name,
            ));
        }
    }

    for ((source, actor), actor_events) in by_source_actor {
        let mut latest_transfer: Option<(Vec<&AuthEvent>, u64, usize, usize)> = None;
        for anchor in actor_events.iter().copied().filter(|event| {
            event
                .lab
                .as_ref()
                .is_some_and(|lab| lab.action.as_deref() == Some("money_transfer"))
        }) {
            let Some(at_ms) = anchor.lab.as_ref().and_then(|lab| lab.at_ms) else {
                continue;
            };
            let window: Vec<_> = actor_events
                .iter()
                .copied()
                .filter(|event| {
                    let Some(lab) = event.lab.as_ref() else {
                        return false;
                    };
                    lab.action.as_deref() == Some("money_transfer")
                        && lab
                            .at_ms
                            .is_some_and(|time| time <= at_ms && at_ms - time <= 600_000)
                })
                .collect();
            let amount_minor = window
                .iter()
                .filter_map(|event| event.lab.as_ref()?.amount_minor)
                .fold(0_u64, u64::saturating_add);
            let amount_count = window
                .iter()
                .filter(|event| {
                    event
                        .lab
                        .as_ref()
                        .is_some_and(|lab| lab.amount_minor.is_some())
                })
                .count();
            let recipients: HashSet<_> = window
                .iter()
                .filter_map(|event| event.lab.as_ref()?.target.as_deref())
                .collect();
            if window.len() >= 3 || amount_minor >= 500_000 || recipients.len() >= 3 {
                latest_transfer = Some((window, amount_minor, recipients.len(), amount_count));
            }
        }
        if let Some((window, amount_minor, recipient_count, amount_count)) = latest_transfer {
            let count = window.len();
            let amount_evidence = if amount_count == count {
                format!(
                    "totaling PHP {}.{:02}",
                    amount_minor / 100,
                    amount_minor % 100
                )
            } else if amount_count == 0 {
                format!("amount unavailable for {count} transfer(s)")
            } else {
                format!(
                    "known amount PHP {}.{:02} across {amount_count} transfer(s); amount unavailable for {}",
                    amount_minor / 100,
                    amount_minor % 100,
                    count - amount_count
                )
            };
            alerts.push(live_alert(
                format!("live-transfers-{source}-{actor}"),
                "Unusual transfer activity",
                if count >= 5 || amount_minor >= 1_000_000 || recipient_count >= 4 { "High" } else { "Medium" },
                format!("{count} successful transfer(s) {amount_evidence} to {recipient_count} recipient(s) within 10 minutes"),
                source,
                None,
                Some(actor.to_string()),
                &window,
                count,
                "",
                "Synthetic banking activity",
            ));
        }

        let mut latest_rejected: Option<Vec<&AuthEvent>> = None;
        for anchor in actor_events.iter().copied().filter(|event| {
            event
                .lab
                .as_ref()
                .is_some_and(|lab| lab.action.as_deref() == Some("transfer_rejected"))
        }) {
            let Some(at_ms) = anchor.lab.as_ref().and_then(|lab| lab.at_ms) else {
                continue;
            };
            let window: Vec<_> = actor_events
                .iter()
                .copied()
                .filter(|event| {
                    let Some(lab) = event.lab.as_ref() else {
                        return false;
                    };
                    lab.action.as_deref() == Some("transfer_rejected")
                        && lab
                            .at_ms
                            .is_some_and(|time| time <= at_ms && at_ms - time <= 600_000)
                })
                .collect();
            if window.len() >= 3 {
                latest_rejected = Some(window);
            }
        }
        if let Some(window) = latest_rejected {
            let count = window.len();
            alerts.push(live_alert(
                format!("live-transfer-rejected-{source}-{actor}"),
                "Repeated rejected transfer attempts",
                "Medium",
                format!("{count} transfer attempts were rejected for {actor} within 10 minutes"),
                source,
                None,
                Some(actor.to_string()),
                &window,
                count,
                "",
                "Synthetic banking activity",
            ));
        }

        let export_events: Vec<_> = actor_events
            .iter()
            .copied()
            .filter(|event| {
                event
                    .lab
                    .as_ref()
                    .is_some_and(|lab| lab.action.as_deref() == Some("admin_export"))
            })
            .collect();
        let mut latest_export_window: Option<(Vec<&AuthEvent>, u32, usize)> = None;
        for anchor in export_events.iter().copied() {
            let Some(at_ms) = anchor.lab.as_ref().and_then(|lab| lab.at_ms) else {
                continue;
            };
            let window: Vec<_> = export_events
                .iter()
                .copied()
                .filter(|event| {
                    event
                        .lab
                        .as_ref()
                        .and_then(|lab| lab.at_ms)
                        .is_some_and(|time| time <= at_ms && at_ms - time <= 600_000)
                })
                .collect();
            let rows = window
                .iter()
                .filter_map(|event| event.lab.as_ref()?.record_count)
                .fold(0_u32, u32::saturating_add);
            let known_count = window
                .iter()
                .filter(|event| {
                    event
                        .lab
                        .as_ref()
                        .is_some_and(|lab| lab.record_count.is_some())
                })
                .count();
            if window.len() >= 2 || rows >= 50 {
                latest_export_window = Some((window, rows, known_count));
            }
        }
        if let Some((exports, total_rows, known_export_count)) = latest_export_window {
            let count = exports.len();
            let row_evidence = if known_export_count == count {
                format!("{total_rows} account row(s)")
            } else if known_export_count == 0 {
                format!("row count unavailable for {count} export(s)")
            } else {
                format!(
                    "{total_rows} known account row(s); row count unavailable for {} export(s)",
                    count - known_export_count
                )
            };
            alerts.push(live_alert(
                format!("live-admin-export-{source}-{actor}"),
                "Repeated or bulk account export",
                if count >= 3 || total_rows >= 100 {
                    "High"
                } else {
                    "Medium"
                },
                format!("{count} successful account export(s), {row_evidence}"),
                source,
                None,
                Some(actor.to_string()),
                &exports,
                count,
                "T1213",
                "Data from Information Repositories",
            ));
        }

        let denied_export_events: Vec<_> = actor_events
            .iter()
            .copied()
            .filter(|event| {
                event.lab.as_ref().is_some_and(|lab| {
                    lab.status == Some(403) && lab.detail == "POST /admin/export"
                })
            })
            .collect();
        let mut latest_denied: Option<Vec<&AuthEvent>> = None;
        for anchor in denied_export_events.iter().copied() {
            let Some(at_ms) = anchor.lab.as_ref().and_then(|lab| lab.at_ms) else {
                continue;
            };
            let window: Vec<_> = denied_export_events
                .iter()
                .copied()
                .filter(|event| {
                    event
                        .lab
                        .as_ref()
                        .and_then(|lab| lab.at_ms)
                        .is_some_and(|time| time <= at_ms && at_ms - time <= 600_000)
                })
                .collect();
            latest_denied = Some(window);
        }
        let denied_exports = latest_denied.unwrap_or_default();
        if !denied_exports.is_empty() {
            let count = denied_exports.len();
            alerts.push(live_alert(
                format!("live-admin-export-denied-{source}-{actor}"),
                "Admin export access denied",
                "Medium",
                format!("{count} denied attempt(s) to export account data by {actor}"),
                source,
                None,
                Some(actor.to_string()),
                &denied_exports,
                count,
                "T1213",
                "Data from Information Repositories",
            ));
        }
    }
    alerts
}

fn live_entropy(value: &str) -> f64 {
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

fn detect_extended_live_lab(events: &[AuthEvent]) -> Vec<Alert> {
    let mut alerts = Vec::new();
    let mut by_source: BTreeMap<&str, Vec<&AuthEvent>> = BTreeMap::new();
    for event in events {
        if event.lab.as_ref().is_some_and(|lab| {
            matches!(lab.kind.as_str(), "http" | "network" | "dns") && lab.at_ms.is_some()
        }) {
            by_source
                .entry(event.source_ip.as_str())
                .or_default()
                .push(event);
        }
    }

    for (source, source_events) in by_source {
        let Some(latest_ms) = source_events
            .iter()
            .filter_map(|event| event.lab.as_ref()?.at_ms)
            .max()
        else {
            continue;
        };
        let latest_pair_session = source_events
            .iter()
            .filter(|event| {
                event.lab.as_ref().is_some_and(|lab| {
                    lab.kind == "http"
                        && lab.action.as_deref() == Some("login_failed")
                        && lab.credential_pair_ref.is_some()
                })
            })
            .max_by_key(|event| event.lab.as_ref().and_then(|lab| lab.at_ms))
            .and_then(|event| event.lab.as_ref())
            .and_then(|lab| lab.sensor_session_id.as_deref());
        let failures: Vec<_> = source_events
            .iter()
            .copied()
            .filter(|event| {
                let Some(lab) = event.lab.as_ref() else {
                    return false;
                };
                lab.kind == "http"
                    && lab.action.as_deref() == Some("login_failed")
                    && lab.credential_pair_ref.is_some()
                    && lab.sensor_session_id.as_deref() == latest_pair_session
                    && lab
                        .at_ms
                        .is_some_and(|at| at <= latest_ms && latest_ms - at <= 600_000)
            })
            .collect();
        let pair_refs: HashSet<_> = failures
            .iter()
            .filter_map(|event| event.lab.as_ref()?.credential_pair_ref.as_deref())
            .collect();
        let usernames: HashSet<_> = failures
            .iter()
            .filter_map(|event| event.lab.as_ref()?.actor.as_deref())
            .collect();
        if pair_refs.len() >= 8 && usernames.len() >= 5 {
            alerts.push(live_alert(
                format!("live-credential-stuffing-{source}"),
                "Possible credential stuffing",
                if pair_refs.len() >= 20 { "High" } else { "Medium" },
                format!("{} distinct failed credential-pair fingerprints across {} account names from one source within 10 minutes; passwords and password hashes were not recorded", pair_refs.len(), usernames.len()),
                source,
                None,
                None,
                &failures,
                pair_refs.len(),
                "T1110.004",
                "Credential Stuffing",
            ));
        }

        let risky: Vec<_> = source_events
            .iter()
            .copied()
            .filter(|event| {
                event.lab.as_ref().is_some_and(|lab| {
                    matches!(
                        lab.action.as_deref(),
                        Some("money_transfer" | "cross_account_read" | "admin_export")
                    )
                })
            })
            .collect();
        for action_event in risky {
            let Some(action) = action_event.lab.as_ref() else {
                continue;
            };
            let (Some(actor), Some(session_ref), Some(action_ms)) = (
                action.actor.as_deref(),
                action.session_ref.as_deref(),
                action.at_ms,
            ) else {
                continue;
            };
            let success = source_events.iter().copied().find(|event| {
                event.lab.as_ref().is_some_and(|lab| {
                    lab.action.as_deref() == Some("login_success")
                        && lab.actor.as_deref() == Some(actor)
                        && lab.session_ref.as_deref() == Some(session_ref)
                        && lab
                            .at_ms
                            .is_some_and(|at| at <= action_ms && action_ms - at <= 600_000)
                })
            });
            let Some(success) = success else {
                continue;
            };
            let Some(success_ms) = success.lab.as_ref().and_then(|lab| lab.at_ms) else {
                continue;
            };
            let related_failures: Vec<_> = source_events
                .iter()
                .copied()
                .filter(|event| {
                    event.lab.as_ref().is_some_and(|lab| {
                        lab.action.as_deref() == Some("login_failed")
                            && lab.actor.as_deref() == Some(actor)
                            && lab
                                .at_ms
                                .is_some_and(|at| at <= success_ms && success_ms - at <= 600_000)
                    })
                })
                .collect();
            if related_failures.len() < 3 {
                continue;
            }
            let action_name = match action.action.as_deref() {
                Some("money_transfer") => "a money transfer",
                Some("cross_account_read") => "a cross-account read",
                _ => "an account export",
            };
            let mut evidence_events = related_failures.clone();
            evidence_events.push(success);
            evidence_events.push(action_event);
            evidence_events.sort_by_key(|event| event.lab.as_ref().and_then(|lab| lab.at_ms));
            alerts.push(live_alert(
                format!("live-risky-action-{session_ref}"),
                "Risky action after suspicious sign-in",
                "High",
                format!("{} failed sign-in(s) for {actor} preceded a successful sign-in; the same session then performed {action_name}", related_failures.len()),
                source,
                None,
                Some(actor.to_string()),
                &evidence_events,
                related_failures.len() + 2,
                "T1078",
                "Valid Accounts",
            ));
            if action.action.as_deref() == Some("money_transfer") {
                let recipient = action.target.as_deref().unwrap_or("unknown");
                let new_recipient = !source_events.iter().any(|event| {
                    event.lab.as_ref().is_some_and(|lab| {
                        lab.action.as_deref() == Some("money_transfer")
                            && lab.actor.as_deref() == Some(actor)
                            && lab.target.as_deref() == Some(recipient)
                            && lab.at_ms.is_some_and(|at| at < action_ms)
                    })
                });
                let high_value = action.amount_minor.is_some_and(|amount| amount >= 500_000);
                if high_value || (new_recipient && related_failures.len() >= 5) {
                    alerts.push(live_alert(
                        format!("live-financial-theft-{session_ref}"),
                        "Possible financial theft activity",
                        "High",
                        format!("A transfer to {recipient} followed {} failed sign-ins and a successful sign-in in the same session; this is an investigation signal, not proof of theft", related_failures.len()),
                        source,
                        None,
                        Some(actor.to_string()),
                        &evidence_events,
                        related_failures.len() + 2,
                        "T1657",
                        "Financial Theft",
                    ));
                }
            }
        }

        let http: Vec<_> = source_events
            .iter()
            .copied()
            .filter(|event| {
                event.lab.as_ref().is_some_and(|lab| {
                    lab.kind == "http"
                        && lab
                            .at_ms
                            .is_some_and(|at| latest_ms.saturating_sub(at) <= 10_000)
                })
            })
            .collect();
        if http.len() >= 30 {
            let errors = http
                .iter()
                .filter(|event| {
                    event
                        .lab
                        .as_ref()
                        .is_some_and(|lab| lab.status.is_some_and(|status| status >= 500))
                })
                .count();
            let mut latency: Vec<_> = http
                .iter()
                .filter_map(|event| event.lab.as_ref()?.request_duration_ms)
                .collect();
            latency.sort_unstable();
            let p95 = latency
                .get((latency.len().saturating_mul(95).saturating_add(99) / 100).saturating_sub(1))
                .copied()
                .unwrap_or_default();
            if errors >= 5 || p95 >= 1_000 {
                alerts.push(live_alert(
                    format!("live-application-exhaustion-{source}"),
                    "Possible application exhaustion with service impact",
                    if errors >= 10 || p95 >= 3_000 { "High" } else { "Medium" },
                    format!("{} HTTP requests in 10 seconds with {errors} server errors and p95 response time {p95} ms", http.len()),
                    source,
                    None,
                    None,
                    &http,
                    http.len(),
                    "T1499.003",
                    "Application Exhaustion Flood",
                ));
            }
        }

        let network: Vec<_> = source_events
            .iter()
            .copied()
            .filter(|event| {
                event.lab.as_ref().is_some_and(|lab| {
                    lab.kind == "network"
                        && lab
                            .at_ms
                            .is_some_and(|at| latest_ms.saturating_sub(at) <= 30_000)
                })
            })
            .collect();
        let ports: HashSet<_> = network
            .iter()
            .filter_map(|event| event.lab.as_ref()?.port.filter(|port| *port > 0))
            .collect();
        let destinations: HashSet<_> = network
            .iter()
            .filter_map(|event| event.lab.as_ref()?.destination_ip.as_deref())
            .collect();
        if ports.len() >= 10 || destinations.len() >= 5 {
            alerts.push(live_alert(
                format!("live-network-scan-{source}"),
                "Possible network service discovery",
                "Medium",
                format!("{} distinct destination ports across {} destination hosts from this source in 30 seconds", ports.len(), destinations.len()),
                source,
                None,
                None,
                &network,
                network.len(),
                "T1046",
                "Network Service Discovery",
            ));
        }

        let dns: Vec<_> = source_events
            .iter()
            .copied()
            .filter(|event| {
                event.lab.as_ref().is_some_and(|lab| {
                    lab.kind == "dns"
                        && lab
                            .at_ms
                            .is_some_and(|at| latest_ms.saturating_sub(at) <= 300_000)
                })
            })
            .collect();
        let unusual_types = dns
            .iter()
            .filter(|event| {
                event
                    .lab
                    .as_ref()
                    .is_some_and(|lab| matches!(lab.dns_type.as_deref(), Some("TXT" | "NULL")))
            })
            .count();
        let high_entropy = dns.iter().any(|event| {
            event.lab.as_ref().is_some_and(|lab| {
                lab.dns_query.as_deref().is_some_and(|query| {
                    query
                        .trim_end_matches('.')
                        .split('.')
                        .any(|label| label.len() >= 18 && live_entropy(label) >= 3.6)
                })
            })
        });
        if high_entropy || unusual_types >= 5 {
            alerts.push(live_alert(
                format!("live-dns-unusual-{source}"),
                "Unusual DNS query pattern",
                "Medium",
                format!(
                    "{} DNS request(s) in 5 minutes; {unusual_types} used TXT or NULL records{}",
                    dns.len(),
                    if high_entropy {
                        "; at least one subdomain label had high entropy"
                    } else {
                        ""
                    }
                ),
                source,
                None,
                None,
                &dns,
                dns.len(),
                "T1071.004",
                "Application Layer Protocol: DNS",
            ));
        }
        let mut by_name: BTreeMap<&str, Vec<&AuthEvent>> = BTreeMap::new();
        for event in &dns {
            if let Some(name) = event.lab.as_ref().and_then(|lab| lab.dns_query.as_deref()) {
                by_name.entry(name).or_default().push(*event);
            }
        }
        for (name, named_events) in by_name {
            if named_events.len() < 6 {
                continue;
            }
            let times: Vec<_> = named_events
                .iter()
                .filter_map(|event| event.lab.as_ref()?.at_ms)
                .collect();
            let intervals: Vec<_> = times
                .windows(2)
                .map(|pair| pair[1].saturating_sub(pair[0]))
                .collect();
            let regular = intervals
                .iter()
                .filter(|interval| **interval >= 2_000 && **interval <= 120_000)
                .count();
            if regular >= 5 && regular * 4 >= intervals.len() * 3 {
                alerts.push(live_alert(
                    format!("live-dns-beacon-{source}-{name}"),
                    "Possible periodic DNS beaconing",
                    "Medium",
                    format!("{} requests for the same DNS name showed repeated 2–120 second intervals in 5 minutes", times.len()),
                    source,
                    None,
                    None,
                    &named_events,
                    times.len(),
                    "T1071.004",
                    "Application Layer Protocol: DNS",
                ));
            }
        }

        let alternative: Vec<_> = network
            .iter()
            .copied()
            .filter(|event| {
                event.lab.as_ref().is_some_and(|lab| {
                    lab.direction.as_deref() == Some("outbound")
                        && matches!(lab.protocol.as_deref(), Some("UDP" | "ICMP"))
                })
            })
            .collect();
        let sent: u64 = alternative
            .iter()
            .filter_map(|event| event.lab.as_ref()?.bytes_sent)
            .fold(0, u64::saturating_add);
        if sent >= 1_048_576 {
            alerts.push(live_alert(
                format!("live-alternate-protocol-volume-{source}"),
                "Possible high-volume transfer over an alternate protocol",
                "Medium",
                format!("{} outbound UDP/ICMP flow(s) reported {sent} bytes in the retained window; metadata alone does not prove exfiltration", alternative.len()),
                source,
                None,
                None,
                &alternative,
                alternative.len(),
                "T1048",
                "Exfiltration Over Alternative Protocol",
            ));
        }
    }
    alerts
}

fn detect_global_live_lab(events: &[AuthEvent]) -> Vec<Alert> {
    let mut alerts = Vec::new();
    let live_events: Vec<_> = events
        .iter()
        .filter(|event| event.lab.is_some() && event.epoch.is_some())
        .collect();

    let mut by_session: BTreeMap<(Option<&str>, &str), Vec<&AuthEvent>> = BTreeMap::new();
    for event in &live_events {
        let Some(lab) = event.lab.as_ref() else {
            continue;
        };
        if let Some(session_ref) = lab.session_ref.as_deref() {
            by_session
                .entry((lab.monitor_session_id.as_deref(), session_ref))
                .or_default()
                .push(event);
        }
    }
    for ((_, session_ref), session_events) in by_session {
        let mut latest: Option<Vec<&AuthEvent>> = None;
        for anchor in session_events.iter().copied() {
            let Some(at_ms) = anchor.lab.as_ref().and_then(|lab| lab.at_ms) else {
                continue;
            };
            let window: Vec<_> = session_events
                .iter()
                .copied()
                .filter(|event| {
                    event
                        .lab
                        .as_ref()
                        .and_then(|lab| lab.at_ms)
                        .is_some_and(|time| time <= at_ms && at_ms - time <= 300_000)
                })
                .collect();
            let sources: HashSet<_> = window
                .iter()
                .map(|event| event.source_ip.as_str())
                .collect();
            let agents: HashSet<_> = window
                .iter()
                .filter_map(|event| {
                    event
                        .lab
                        .as_ref()?
                        .user_agent
                        .as_deref()
                        .filter(|agent| !agent.is_empty())
                })
                .collect();
            if sources.len() >= 2 || agents.len() >= 2 {
                latest = Some(window);
            }
        }
        if let Some(window) = latest {
            let source = window
                .last()
                .map_or("Unknown", |event| event.source_ip.as_str());
            let actors: HashSet<_> = window
                .iter()
                .filter_map(|event| event.lab.as_ref()?.actor.as_deref())
                .collect();
            let sources: HashSet<_> = window
                .iter()
                .map(|event| event.source_ip.as_str())
                .collect();
            let agents: HashSet<_> = window
                .iter()
                .filter_map(|event| {
                    event
                        .lab
                        .as_ref()?
                        .user_agent
                        .as_deref()
                        .filter(|agent| !agent.is_empty())
                })
                .collect();
            alerts.push(live_alert(
                format!("live-session-context-{source}-{}", session_ref.chars().take(8).collect::<String>()),
                "Possible session context anomaly",
                "Medium",
                format!(
                    "The same keyed session fingerprint for {} appeared from {} source addresses and {} user-agent values within 5 minutes; this indicates context change, not proof of cookie theft",
                    actors.into_iter().next().unwrap_or("unknown"), sources.len(), agents.len()
                ),
                source,
                None,
                None,
                &window,
                window.len(),
                "T1550.004",
                "Web Session Cookie Use",
            ));
        }
    }

    let mut by_capture: BTreeMap<&str, Vec<&AuthEvent>> = BTreeMap::new();
    for event in &live_events {
        if let Some(session) = event
            .lab
            .as_ref()
            .and_then(|lab| lab.monitor_session_id.as_deref())
        {
            by_capture.entry(session).or_default().push(event);
        }
    }
    for (session, capture_events) in by_capture {
        let retention = capture_events
            .iter()
            .filter_map(|event| event.lab.as_ref()?.events_outside_retention)
            .max()
            .unwrap_or(0);
        let reported_sensor_gaps = capture_events
            .iter()
            .filter_map(|event| event.lab.as_ref()?.sensor_sequence_gaps)
            .max()
            .unwrap_or(0);
        let server_now = capture_events
            .iter()
            .filter_map(|event| event.lab.as_ref()?.server_time_ms)
            .max()
            .unwrap_or(0);
        let mut sensor_sequences: BTreeMap<&str, Vec<(u64, u64)>> = BTreeMap::new();
        for event in &capture_events {
            if let Some(lab) = event.lab.as_ref() {
                if let (Some(sensor), Some(sequence), Some(received_at)) = (
                    lab.sensor_session_id.as_deref(),
                    lab.sensor_sequence,
                    lab.received_at_ms,
                ) {
                    sensor_sequences
                        .entry(sensor)
                        .or_default()
                        .push((sequence, received_at));
                }
            }
        }
        let computed_sensor_gaps: u64 = sensor_sequences
            .values_mut()
            .map(|sequences| {
                sequences.sort_unstable_by_key(|(sequence, _)| *sequence);
                sequences
                    .windows(2)
                    .filter_map(|pair| {
                        let missing = pair[1].0.saturating_sub(pair[0].0).saturating_sub(1);
                        (missing > 0 && server_now.saturating_sub(pair[1].1) >= 5_000)
                            .then_some(missing)
                    })
                    .sum::<u64>()
            })
            .sum();
        let mut monitor_sequences: Vec<_> = capture_events
            .iter()
            .filter_map(|event| event.lab.as_ref()?.sequence)
            .collect();
        monitor_sequences.sort_unstable();
        monitor_sequences.dedup();
        let monitor_gaps: u64 = monitor_sequences
            .windows(2)
            .map(|pair| pair[1].saturating_sub(pair[0]).saturating_sub(1))
            .sum();
        let gaps = reported_sensor_gaps
            .max(computed_sensor_gaps)
            .max(monitor_gaps);
        if retention == 0 && gaps == 0 {
            continue;
        }
        let representative: Vec<_> = capture_events.iter().copied().take(100).collect();
        let source = representative
            .last()
            .map_or("Unknown", |event| event.source_ip.as_str());
        alerts.push(live_alert(
            format!("live-capture-integrity-{session}"),
            "Capture health and retention",
            if gaps > 0 { "Medium" } else { "Info" },
            format!(
                "Capture session {} reports {gaps} missing sensor or monitor sequence(s); {} older event(s) have rolled out of the latest 1,500-event live window. A new capture session after restart is expected and is not treated as tampering.",
                session.chars().take(12).collect::<String>(), retention
            ),
            source,
            None,
            None,
            &representative,
            (gaps + retention).min(usize::MAX as u64) as usize,
            "",
            "Capture integrity and retention",
        ));
    }
    alerts
}

fn account_id_from_detail(detail: &str) -> Option<u64> {
    let (_, path) = detail.split_once(' ')?;
    let id = path.strip_prefix("/accounts/")?.split('/').next()?;
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    id.parse().ok()
}

fn probe_paths(events: &[&AuthEvent]) -> HashSet<String> {
    events
        .iter()
        .filter_map(|event| {
            let lab = event.lab.as_ref()?;
            let is_probe = lab.status == Some(404)
                || (lab.status == Some(302)
                    && lab.action.as_deref() == Some("authentication_required"));
            is_probe
                .then(|| lab.detail.split_once(' ').map(|(_, path)| path.to_string()))
                .flatten()
        })
        .collect()
}

fn live_alert(
    id: String,
    title: &str,
    severity: &str,
    description: String,
    source: &str,
    username: Option<String>,
    actor: Option<String>,
    events: &[&AuthEvent],
    count: usize,
    technique: &str,
    technique_name: &str,
) -> Alert {
    Alert {
        id,
        title: title.to_string(),
        severity: severity.to_string(),
        description,
        source_ip: source.to_string(),
        username,
        actor,
        source_files: source_files_for(events.iter().copied()),
        count,
        first_seen: events
            .first()
            .map_or_else(String::new, |event| event.timestamp.clone()),
        last_seen: events
            .last()
            .map_or_else(String::new, |event| event.timestamp.clone()),
        technique: technique.to_string(),
        technique_name: technique_name.to_string(),
    }
}

fn source_files_for<'a>(events: impl IntoIterator<Item = &'a AuthEvent>) -> Vec<String> {
    let mut seen = HashSet::new();
    events
        .into_iter()
        .filter_map(|event| {
            seen.insert(event.source_file.clone())
                .then(|| event.source_file.clone())
        })
        .collect()
}

fn first_window<'a>(
    events: &[&'a AuthEvent],
    minimum: usize,
    seconds: i64,
) -> Option<Vec<&'a AuthEvent>> {
    events.windows(minimum).find_map(|candidate| {
        let first = candidate.first()?.epoch?;
        let last = candidate.last()?.epoch?;
        (last - first <= seconds).then(|| candidate.to_vec())
    })
}

fn first_spray_window<'a>(events: &[&'a AuthEvent]) -> Option<Vec<&'a AuthEvent>> {
    for start in 0..events.len() {
        let first = events[start].epoch?;
        let mut accounts = HashSet::new();
        for end in start..events.len() {
            let event = events[end];
            if event.epoch? - first > TEN_MINUTES {
                break;
            }
            accounts.insert(event.username.as_str());
            if end - start + 1 >= SPRAY_FAILURES && accounts.len() >= SPRAY_ACCOUNTS {
                return Some(events[start..=end].to_vec());
            }
        }
    }
    None
}

fn month_number(month: &str) -> Option<u32> {
    [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|name| *name == month)
    .map(|index| index as u32 + 1)
}

fn days_in_month(year: i32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if year % 400 == 0 || year % 4 == 0 && year % 100 != 0 => Some(29),
        2 => Some(28),
        _ => None,
    }
}

fn parse_iso_time(value: &str) -> Option<i64> {
    let date_time = value.split_once('T')?;
    let mut date = date_time.0.split('-');
    let year: i32 = date.next()?.parse().ok()?;
    let month: u32 = date.next()?.parse().ok()?;
    let day: u32 = date.next()?.parse().ok()?;
    if day == 0 || day > days_in_month(year, month)? {
        return None;
    }
    let time = date_time.1;
    let digits: String = time
        .chars()
        .take_while(|ch| ch.is_ascii_digit() || *ch == ':')
        .collect();
    let mut clock = digits.split(':');
    let hour: u32 = clock.next()?.parse().ok()?;
    let minute: u32 = clock.next()?.parse().ok()?;
    let second: u32 = clock.next()?.parse().ok()?;
    let offset_start = time.find(|character| character == '+' || character == '-');
    let offset = offset_start
        .and_then(|index| {
            let sign = if time.as_bytes()[index] == b'+' {
                1
            } else {
                -1
            };
            let mut parts = time[index + 1..].split(':');
            Some(
                sign * (parts.next()?.parse::<i64>().ok()? * 3600
                    + parts.next()?.get(..2)?.parse::<i64>().ok()? * 60),
            )
        })
        .unwrap_or(0);
    Some(
        civil_to_days(year, month, day) * 86_400 + (hour * 3600 + minute * 60 + second) as i64
            - offset,
    )
}

fn parse_iso_millis(value: &str) -> Option<i64> {
    let seconds = parse_iso_time(value)?;
    let fraction = if let Some((_, fraction)) = value.split_once('.') {
        let digits: String = fraction
            .chars()
            .take_while(|character| character.is_ascii_digit())
            .take(3)
            .collect();
        if digits.is_empty() {
            0
        } else {
            digits.parse::<i64>().ok()? * 10_i64.pow((3 - digits.len()) as u32)
        }
    } else {
        0
    };
    Some(seconds * 1_000 + fraction)
}

fn format_epoch(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400) + 719_468;
    let seconds = epoch.rem_euclid(86_400);
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_part + 2) / 5 + 1;
    let month = month_part + if month_part < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60
    )
}

fn civil_to_days(year: i32, month: u32, day: u32) -> i64 {
    let year = year - i32::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let adjusted_month = month as i32 + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day as i32 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    (era * 146_097 + day_of_era - 719_468) as i64
}
