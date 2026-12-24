use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::domain::models::{CaveatBinding, CaveatEvalContext};

/// Evaluates a strongly-typed ABAC caveat binding against `CaveatEvalContext` (`AD-08`).
/// Fails closed (`false`) on unknown caveats, missing attributes, or parse errors.
#[must_use]
pub fn evaluate_caveat(binding: &CaveatBinding, ctx: &CaveatEvalContext) -> bool {
    match binding.name.as_str() {
        "ip_in_cidr" => eval_ip_in_cidr(&binding.params, ctx),
        "current_time_between" => eval_time_between(&binding.params, ctx),
        "req_amr_includes" => eval_amr_includes(&binding.params, ctx),
        "max_numeric_limit" => eval_max_numeric_limit(&binding.params, ctx),
        "lan_or_passkey" => eval_lan_or_passkey(&binding.params, ctx),
        _ => false,
    }
}

fn eval_ip_in_cidr(params: &Value, ctx: &CaveatEvalContext) -> bool {
    let Some(raw_ip) = ctx.client_ip.as_deref() else {
        return false;
    };
    let Ok(ip) = raw_ip.trim().parse::<IpAddr>() else {
        return false;
    };
    if let Some(single) = params.get("cidr").and_then(Value::as_str) {
        return ip_matches_cidr(ip, single);
    }
    if let Some(list) = params.get("cidrs").and_then(Value::as_array) {
        return list
            .iter()
            .filter_map(Value::as_str)
            .any(|cidr| ip_matches_cidr(ip, cidr));
    }
    false
}

fn eval_time_between(params: &Value, ctx: &CaveatEvalContext) -> bool {
    let now = ctx.request_time.unwrap_or_else(Utc::now);
    let Some(start_raw) = params.get("not_before").and_then(Value::as_str) else {
        return false;
    };
    let Some(end_raw) = params.get("not_after").and_then(Value::as_str) else {
        return false;
    };
    let Ok(start) = DateTime::parse_from_rfc3339(start_raw) else {
        return false;
    };
    let Ok(end) = DateTime::parse_from_rfc3339(end_raw) else {
        return false;
    };
    let start_utc = start.with_timezone(&Utc);
    let end_utc = end.with_timezone(&Utc);
    now >= start_utc && now <= end_utc
}

fn eval_amr_includes(params: &Value, ctx: &CaveatEvalContext) -> bool {
    if let Some(req_amr) = params.get("amr").and_then(Value::as_str) {
        return ctx.amr.iter().any(|a| a.eq_ignore_ascii_case(req_amr));
    }
    if let Some(any_of) = params.get("any_of").and_then(Value::as_array) {
        return any_of.iter().filter_map(Value::as_str).any(|req| {
            ctx.amr
                .iter()
                .any(|actual| actual.eq_ignore_ascii_case(req))
        });
    }
    false
}

fn eval_max_numeric_limit(params: &Value, ctx: &CaveatEvalContext) -> bool {
    let attr_key = params
        .get("attribute")
        .and_then(Value::as_str)
        .unwrap_or("amount");
    let Some(max_val) = params.get("max").and_then(Value::as_i64) else {
        return false;
    };
    let Some(&actual) = ctx.numeric_attributes.get(attr_key) else {
        return false;
    };
    actual <= max_val
}

fn eval_lan_or_passkey(params: &Value, ctx: &CaveatEvalContext) -> bool {
    let required_amr = params
        .get("amr")
        .and_then(Value::as_str)
        .unwrap_or("passkey");
    if ctx.amr.iter().any(|a| a.eq_ignore_ascii_case(required_amr)) {
        return true;
    }
    let Some(raw_ip) = ctx.client_ip.as_deref() else {
        return false;
    };
    let Ok(ip) = raw_ip.trim().parse::<IpAddr>() else {
        return false;
    };
    if let Some(cidrs) = params.get("cidrs").and_then(Value::as_array) {
        return cidrs
            .iter()
            .filter_map(Value::as_str)
            .any(|cidr| ip_matches_cidr(ip, cidr));
    }
    const DEFAULT_SOVEREIGN_LAN: [&str; 3] = ["192.168.100.0/24", "10.0.0.0/8", "127.0.0.0/8"];
    DEFAULT_SOVEREIGN_LAN
        .iter()
        .any(|cidr| ip_matches_cidr(ip, cidr))
}

#[must_use]
pub fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.trim().split_once('/') else {
        return ip.to_string().eq_ignore_ascii_case(cidr.trim());
    };
    let Ok(net_ip) = net_str.trim().parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
        return false;
    };
    match (ip, net_ip) {
        (IpAddr::V4(addr), IpAddr::V4(net)) if prefix <= 32 => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(addr) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(addr), IpAddr::V6(net)) if prefix <= 128 => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(addr) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}
