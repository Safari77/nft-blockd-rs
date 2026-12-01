use std::{collections::HashSet, net::IpAddr, time::Duration};

use serde::{Deserialize, Serialize};

use crate::{
    error::DaemonError,
    nft::nlmsg::{ListedElem, SetId},
};

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Add { set_id: SetId, ips: Vec<IpAddr>, timeout: Option<Duration>, batch: bool },
    Del { set_id: SetId, ips: Vec<IpAddr> },
    List { set_id: SetId },
    Quit,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
enum WireRequest {
    Add {
        family: String,
        table: String,
        set: String,
        #[serde(default)]
        ip: Option<IpAddr>,
        #[serde(default)]
        ips: Option<Vec<IpAddr>>,
        #[serde(default)]
        timeout: Option<u64>,
        #[serde(default)]
        batch: Option<bool>,
    },
    Del {
        family: String,
        table: String,
        set: String,
        #[serde(default)]
        ip: Option<IpAddr>,
        #[serde(default)]
        ips: Option<Vec<IpAddr>>,
    },
    List {
        family: String,
        table: String,
        set: String,
    },
    Quit,
}

#[derive(Serialize)]
struct AddResponse<'a> {
    ok: bool,
    cmd: &'static str,
    added: &'a [IpAddr],
    existed: &'a [IpAddr],
}

#[derive(Serialize)]
struct DelResponse<'a> {
    ok: bool,
    cmd: &'static str,
    deleted: &'a [IpAddr],
    not_found: &'a [IpAddr],
}

#[derive(Serialize)]
struct ListElemLine {
    #[serde(rename = "type")]
    kind: &'static str,
    ip: IpAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires: Option<u64>,
}

#[derive(Serialize)]
struct ListEndLine {
    ok: bool,
    cmd: &'static str,
    count: u64,
}

pub fn parse_command(
    line: &str,
    default_timeout: Option<Duration>,
    max_timeout: Option<Duration>,
    batch_by_default: bool,
) -> Result<Command, DaemonError> {
    let req: WireRequest = serde_json::from_str(line)
        .map_err(|e| DaemonError::BadRequest(format!("invalid JSON request: {e}")))?;

    match req {
        WireRequest::Add { family, table, set, ip, ips, timeout, batch } => {
            let set_id = build_set_id(&family, &table, &set)?;
            let unique_ips = collect_unique_ips(ip, ips)?;
            let resolved_timeout = match timeout {
                None => default_timeout,
                Some(0) => None,
                Some(secs) => {
                    if secs.checked_mul(1000).is_none() {
                        return Err(DaemonError::BadRequest(
                            "timeout exceeds maximum representable milliseconds".to_owned(),
                        ));
                    }
                    Some(Duration::from_secs(secs))
                }
            };
            if let (Some(effective), Some(cap)) = (resolved_timeout, max_timeout)
                && effective > cap
            {
                return Err(DaemonError::BadRequest(format!(
                    "timeout {}s exceeds max_timeout_secs ({}s)",
                    effective.as_secs(),
                    cap.as_secs()
                )));
            }
            Ok(Command::Add {
                set_id,
                ips: unique_ips,
                timeout: resolved_timeout,
                batch: batch.unwrap_or(batch_by_default),
            })
        }
        WireRequest::Del { family, table, set, ip, ips } => {
            let set_id = build_set_id(&family, &table, &set)?;
            let unique_ips = collect_unique_ips(ip, ips)?;
            Ok(Command::Del { set_id, ips: unique_ips })
        }
        WireRequest::List { family, table, set } => {
            let set_id = build_set_id(&family, &table, &set)?;
            Ok(Command::List { set_id })
        }
        WireRequest::Quit => Ok(Command::Quit),
    }
}

pub fn format_add_response(added: &[IpAddr], existed: &[IpAddr]) -> String {
    serialize_ndjson(&AddResponse { ok: true, cmd: "add", added, existed })
}

pub fn format_del_response(deleted: &[IpAddr], not_found: &[IpAddr]) -> String {
    serialize_ndjson(&DelResponse { ok: true, cmd: "del", deleted, not_found })
}

pub fn format_listed_elem(elem: &ListedElem) -> String {
    serialize_ndjson(&ListElemLine {
        kind: "elem",
        ip: elem.ip,
        timeout: elem.timeout_ms.map(|ms| ms / 1000),
        expires: elem.expires_ms.map(|ms| ms.div_ceil(1000)),
    })
}

pub fn format_list_end(count: u64) -> String {
    serialize_ndjson(&ListEndLine { ok: true, cmd: "list", count })
}

pub const fn format_quit_response() -> &'static str {
    "{\"ok\":true,\"cmd\":\"quit\"}\n"
}

fn serialize_ndjson<T: Serialize>(value: &T) -> String {
    match serde_json::to_string(value) {
        Ok(mut line) => {
            line.push('\n');
            line
        }
        Err(_) => DaemonError::Internal("failed to serialize response".to_owned()).to_wire_line(),
    }
}

fn build_set_id(family: &str, table: &str, set: &str) -> Result<SetId, DaemonError> {
    let family = SetId::parse_family(family).map_err(DaemonError::BadRequest)?;
    let table = SetId::parse_name("table", table).map_err(DaemonError::BadRequest)?;
    let set = SetId::parse_name("set", set).map_err(DaemonError::BadRequest)?;
    Ok(SetId { family, table, set })
}

fn collect_unique_ips(
    ip: Option<IpAddr>,
    ips: Option<Vec<IpAddr>>,
) -> Result<Vec<IpAddr>, DaemonError> {
    let raw = match (ip, ips) {
        (Some(single), None) => vec![single],
        (None, Some(list)) => {
            if list.is_empty() {
                return Err(DaemonError::BadRequest("'ips' must not be empty".to_owned()));
            }
            list
        }
        (Some(_), Some(_)) => {
            return Err(DaemonError::BadRequest(
                "specify either 'ip' or 'ips', not both".to_owned(),
            ));
        }
        (None, None) => {
            return Err(DaemonError::BadRequest(
                "missing required 'ips' (or 'ip') field".to_owned(),
            ));
        }
    };

    let mut seen = HashSet::with_capacity(raw.len());
    let mut unique = Vec::with_capacity(raw.len());
    for addr in raw {
        if seen.insert(addr) {
            unique.push(addr);
        }
    }
    Ok(unique)
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "unit tests assert test setup invariants")]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn parse_add_multiple_ips_and_deduplicate() {
        let line = r#"{"cmd":"add","family":"inet","table":"filter","set":"block4","ips":["192.0.2.1","192.0.2.2","192.0.2.1"],"timeout":600,"batch":true}"#;
        let cmd = parse_command(line, Some(Duration::from_secs(3600)), None, false)
            .expect("valid NDJSON add");

        let expected = Command::Add {
            set_id: "inet/filter/block4".parse().expect("valid SetId"),
            ips: vec![
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            ],
            timeout: Some(Duration::from_secs(600)),
            batch: true,
        };
        assert_eq!(cmd, expected);
    }

    #[test]
    fn parse_add_single_ip_and_timeout_zero() {
        let line = r#"{"cmd":"add","family":"inet","table":"filter","set":"block4","ip":"192.0.2.9","timeout":0}"#;
        let cmd = parse_command(line, Some(Duration::from_secs(3600)), None, true)
            .expect("valid single-IP add");

        let expected = Command::Add {
            set_id: "inet/filter/block4".parse().expect("valid SetId"),
            ips: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))],
            timeout: None,
            batch: true,
        };
        assert_eq!(cmd, expected);
    }

    #[test]
    fn parse_add_enforces_max_timeout_cap() {
        let cap = Some(Duration::from_secs(3600));

        // At cap: allowed.
        let ok_line = r#"{"cmd":"add","family":"inet","table":"filter","set":"block4","ip":"192.0.2.1","timeout":3600}"#;
        let cmd = parse_command(ok_line, None, cap, false).expect("timeout at cap must succeed");
        assert!(
            matches!(cmd, Command::Add { timeout: Some(d), .. } if d == Duration::from_secs(3600))
        );

        // Above cap: rejected without leaking the IP.
        let over_line = r#"{"cmd":"add","family":"inet","table":"filter","set":"block4","ip":"192.0.2.1","timeout":3601}"#;
        let err = parse_command(over_line, None, cap, false)
            .expect_err("timeout exceeding cap must fail");
        assert!(matches!(err, DaemonError::BadRequest(_)));
        let msg = err.to_string();
        assert!(msg.contains("3601s") && msg.contains("3600s"), "unexpected msg: {msg}");
        assert!(!msg.contains("192.0.2.1"), "error must not leak IP: {msg}");
    }

    #[test]
    fn parse_del_multiple_ips_list_and_quit() {
        let del = parse_command(
            r#"{"cmd":"del","family":"ip6","table":"raw","set":"block6","ips":["2001:db8::1","2001:db8::2"]}"#,
            None,
            None,
            false,
        )
        .expect("valid multi-IP del");
        assert_eq!(
            del,
            Command::Del {
                set_id: "ip6/raw/block6".parse().expect("valid SetId"),
                ips: vec![
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2)),
                ],
            }
        );

        let list = parse_command(
            r#"{"cmd":"list","family":"ip","table":"filter","set":"block4"}"#,
            None,
            None,
            false,
        )
        .expect("valid list");
        assert_eq!(
            list,
            Command::List { set_id: "ip/filter/block4".parse().expect("valid SetId") }
        );

        let quit = parse_command(r#"{"cmd":"quit"}"#, None, None, false).expect("valid quit");
        assert_eq!(quit, Command::Quit);
    }

    #[test]
    fn parse_rejects_invalid_requests() {
        // Empty ips array
        assert!(
            parse_command(
                r#"{"cmd":"add","family":"inet","table":"filter","set":"block4","ips":[]}"#,
                None,
                None,
                false
            )
            .is_err()
        );
        // Both ip and ips
        assert!(
            parse_command(
                r#"{"cmd":"del","family":"inet","table":"filter","set":"block4","ip":"192.0.2.1","ips":["192.0.2.2"]}"#,
                None,
                None,
                false
            )
            .is_err()
        );
        // Unknown field rejected by deny_unknown_fields
        assert!(
            parse_command(
                r#"{"cmd":"add","family":"inet","table":"filter","set":"block4","ips":["192.0.2.1"],"timout":10}"#,
                None,
                None,
                false
            )
            .is_err()
        );
        // Plain text legacy command rejected
        assert!(parse_command("ADD inet filter block4 192.0.2.1", None, None, false).is_err());
    }

    #[test]
    fn format_ndjson_responses() {
        let added = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))];
        let existed = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))];
        assert_eq!(
            format_add_response(&added, &existed),
            "{\"ok\":true,\"cmd\":\"add\",\"added\":[\"192.0.2.1\"],\"existed\":[\"192.0.2.2\"]}\n"
        );

        assert_eq!(
            format_del_response(&added, &existed),
            "{\"ok\":true,\"cmd\":\"del\",\"deleted\":[\"192.0.2.1\"],\"not_found\":[\"192.0.2.2\"]}\n"
        );

        let elem = ListedElem {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            timeout_ms: Some(3_600_000),
            expires_ms: Some(3_581_500),
        };
        assert_eq!(
            format_listed_elem(&elem),
            "{\"type\":\"elem\",\"ip\":\"192.0.2.1\",\"timeout\":3600,\"expires\":3582}\n"
        );

        let no_timeout_elem = ListedElem {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)),
            timeout_ms: None,
            expires_ms: None,
        };
        assert_eq!(
            format_listed_elem(&no_timeout_elem),
            "{\"type\":\"elem\",\"ip\":\"192.0.2.5\"}\n"
        );

        assert_eq!(format_list_end(2), "{\"ok\":true,\"cmd\":\"list\",\"count\":2}\n");
        assert_eq!(format_quit_response(), "{\"ok\":true,\"cmd\":\"quit\"}\n");
    }
}
