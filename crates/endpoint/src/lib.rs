use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshOutcome {
    FailedPassword,
    AcceptedPassword,
    AcceptedPublicKey,
}

impl SshOutcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::FailedPassword => "Failed sign-in",
            Self::AcceptedPassword => "Successful password sign-in",
            Self::AcceptedPublicKey => "Successful public-key sign-in",
        }
    }

    pub fn outcome(self) -> &'static str {
        match self {
            Self::FailedPassword => "failed",
            _ => "success",
        }
    }
}

pub struct SshAuth<'a> {
    pub outcome: SshOutcome,
    pub account: &'a str,
    pub client: &'a str,
}

pub fn parse_ssh_auth(line: &str) -> Option<SshAuth<'_>> {
    let (outcome, details) = [
        ("Failed password for ", SshOutcome::FailedPassword),
        ("Accepted password for ", SshOutcome::AcceptedPassword),
        ("Accepted publickey for ", SshOutcome::AcceptedPublicKey),
    ]
    .into_iter()
    .find_map(|(prefix, outcome)| Some((outcome, line.split_once(prefix)?.1)))?;
    let (identity, address_part) = details.split_once(" from ")?;
    let account = identity
        .strip_prefix("invalid user ")
        .unwrap_or(identity)
        .trim();
    let client = address_part
        .split_whitespace()
        .next()?
        .trim_matches(['[', ']']);
    if account.is_empty() || client.is_empty() || client == "-" {
        return None;
    }
    Some(SshAuth {
        outcome,
        account,
        client,
    })
}

pub fn parse_syslog_ssh_auth(line: &str) -> Option<SshAuth<'_>> {
    let payload = if let Some(prioritized) = line.strip_prefix('<') {
        let (priority, payload) = prioritized.split_once('>')?;
        if !matches!(priority.parse::<u8>().ok()? / 8, 4 | 10) {
            return None;
        }
        payload
    } else {
        line
    };
    let (header, tag) = payload.split_once("sshd[")?;
    // Older sysklogd forwards only the priority and the tagged message.
    if !header.is_empty() {
        let mut fields = header.split_whitespace();
        if !matches!(
            fields.next()?,
            "Jan"
                | "Feb"
                | "Mar"
                | "Apr"
                | "May"
                | "Jun"
                | "Jul"
                | "Aug"
                | "Sep"
                | "Oct"
                | "Nov"
                | "Dec"
        ) || !(1..=31).contains(&fields.next()?.parse::<u8>().ok()?)
            || fields.next()?.split(':').count() != 3
            || fields.count() > 1
            || !header.ends_with(' ')
        {
            return None;
        }
    }
    let (pid, message) = tag.split_once("]: ")?;
    if pid.is_empty()
        || !pid.bytes().all(|byte| byte.is_ascii_digit())
        || ![
            "Failed password for ",
            "Accepted password for ",
            "Accepted publickey for ",
        ]
        .iter()
        .any(|prefix| message.starts_with(prefix))
    {
        return None;
    }
    let auth = parse_ssh_auth(message)?;
    (valid_identifier(auth.account, 64) && auth.client.parse::<IpAddr>().is_ok()).then_some(auth)
}

pub fn valid_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@' | b'$')
        })
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointAuth {
    pub endpoint_id: String,
    pub endpoint_address: IpAddr,
    pub client_address: IpAddr,
    pub account: String,
    pub outcome: SshOutcome,
    pub received_at_ms: u64,
    pub sensor_session_id: String,
    pub sensor_sequence: u64,
}

pub fn valid_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sysklogd_and_rfc3164_ssh_auth() {
        for line in [
            "<38>sshd[123]: Accepted password for analyst from 192.0.2.8 port 55300 ssh2",
            "<86>Dec  6 15:41:00 lab-node sshd[123]: Accepted password for analyst from 192.0.2.8 port 55300 ssh2",
        ] {
            let auth = parse_syslog_ssh_auth(line).unwrap();
            assert_eq!(auth.account, "analyst");
            assert_eq!(auth.client, "192.0.2.8");
            assert_eq!(auth.outcome.outcome(), "success");
        }
        assert!(
            parse_syslog_ssh_auth(
                "<38>sudo[123]: sshd[456]: Accepted password for analyst from 192.0.2.8"
            )
            .is_none()
        );
    }
}
