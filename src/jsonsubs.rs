use serde_json::Value;
use std::sync::Arc;

/// Keep a single copy of each complete profile even when the panel declares a
/// fallback. Never derive Debug: arbitrary subtrees can contain credentials.
pub struct ServerEntry {
    pub profile: Arc<Value>,
    pub slot: usize,
}

impl ServerEntry {
    pub fn outbound(&self) -> &Value {
        &self.profile["outbounds"][self.slot]
    }

    /// The endpoint is only a hint for the optional TCP pre-filter.
    /// New protocols and chained transports need not expose an address here.
    pub fn endpoint(&self) -> Option<(&str, u16)> {
        let settings = &self.outbound()["settings"];
        let server = settings
            .pointer("/vnext/0")
            .or_else(|| settings.pointer("/servers/0"))
            .unwrap_or(settings);
        let port = &server["port"];
        let number = port
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .or_else(|| port.as_str()?.parse().ok())?;
        Some((server["address"].as_str()?, number))
    }
}

/// A panel can serve one Xray object or a list of independent profiles.
/// Preserve the body and leave transport-specific validation to Xray.
pub fn parse_json_subscription(
    body: &str,
    mut report: impl FnMut(&str),
) -> Option<Vec<ServerEntry>> {
    // Base64 is a normal alternative. Only diagnose JSON-looking bodies here.
    if !body.trim_start().starts_with(['[', '{']) {
        return None;
    }
    let value: Value = serde_json::from_str(body)
        .map_err(|error| {
            report(&format!(
                "invalid JSON at line {}, column {} ({:?})",
                error.line(),
                error.column(),
                error.classify()
            ));
        })
        .ok()?;
    let array = match value {
        Value::Array(array) => array,
        Value::Object(_) if value["outbounds"].as_array().is_some_and(|o| !o.is_empty()) => {
            vec![value]
        }
        _ => {
            report("expected an Xray profile or array of profiles");
            return None;
        }
    };
    if !array.is_empty() && !array.iter().any(|entry| entry["outbounds"].is_array()) {
        report("expected an outbounds array in a profile");
        return None;
    }

    let mut entries = Vec::new();
    let mut fallbacks = Vec::new();
    for (index, entry) in array.into_iter().enumerate() {
        let profile = Arc::new(entry);
        let Some(outbounds) = profile["outbounds"].as_array() else {
            report(&format!(
                "$[{index}].outbounds: expected an array, skipping profile"
            ));
            continue;
        };
        let candidate = |slot| ServerEntry {
            profile: Arc::clone(&profile),
            slot,
        };
        if !is_candidate(outbounds, 0) {
            report(&format!(
                "$[{index}].outbounds[0]: missing or invalid proxy, skipping profile"
            ));
            continue;
        }
        entries.push(candidate(0));
        if let Some(slot) = fallback_slot(&profile["routing"], outbounds) {
            if is_candidate(outbounds, slot) {
                fallbacks.push(candidate(slot));
            } else {
                report(&format!(
                    "$[{index}].outbounds[{slot}]: invalid fallback, skipping candidate"
                ));
            }
        }
    }
    entries.extend(fallbacks);
    Some(entries)
}

pub(crate) fn is_candidate(outbounds: &[Value], slot: usize) -> bool {
    let Some(outbound) = outbounds.get(slot) else {
        return false;
    };
    let Some(protocol) = outbound["protocol"].as_str() else {
        return false;
    };
    if protocol.trim().is_empty() || matches!(protocol, "freedom" | "blackhole" | "dns") {
        return false;
    }
    // Never silently rebind an ambiguous named dependency to another outbound.
    let dialer = &outbound["streamSettings"]["sockopt"]["dialerProxy"];
    if !dialer.is_null() && dialer != "" {
        let mut targets = outbounds
            .iter()
            .enumerate()
            .filter(|(_, out)| out["tag"] == *dialer);
        if !dialer.is_string()
            || !matches!(targets.next(), Some((i,_)) if i != slot)
            || targets.next().is_some()
        {
            return false;
        }
    }
    if slot == 0 {
        return true;
    }
    // A catch-all fallback may point at a malformed endpoint; never
    // disqualify an opaque transport just because it has no endpoint.
    let settings = &outbound["settings"];
    let server = settings
        .pointer("/vnext/0")
        .or_else(|| settings.pointer("/servers/0"))
        .unwrap_or(settings);
    match &server["port"] {
        Value::Number(n) => n.as_u64().is_some_and(|p| (1..=65535).contains(&p)),
        Value::String(p) if p.bytes().all(|c| c.is_ascii_digit()) => {
            p.parse::<u16>().is_ok_and(|p| p != 0)
        }
        _ => true,
    }
}

/// Only honor a fallback explicitly selected by a catch-all TCP rule.
/// A balancer selector is a list of outbound tag prefixes.
fn fallback_slot(routing: &Value, outbounds: &[Value]) -> Option<usize> {
    let rule = routing["rules"].as_array()?.last()?.as_object()?;
    if rule
        .keys()
        .any(|key| !matches!(key.as_str(), "type" | "network" | "balancerTag"))
        || rule.get("type")? != "field"
        || !rule
            .get("network")?
            .as_str()?
            .split(',')
            .any(|n| n.trim() == "tcp")
    {
        return None;
    }
    let tag = rule
        .get("balancerTag")?
        .as_str()
        .filter(|s| !s.is_empty())?;
    let [balancer] = routing["balancers"].as_array()?.as_slice() else {
        return None;
    };
    let first = outbounds.first()?["tag"]
        .as_str()
        .filter(|s| !s.is_empty())?;
    if balancer["tag"] != tag
        || !balancer["selector"].as_array()?.iter().any(|s| {
            s.as_str()
                .is_some_and(|prefix| !prefix.is_empty() && first.starts_with(prefix))
        })
    {
        return None;
    }
    if outbounds.iter().skip(1).any(|ob| ob["tag"] == first) {
        return None;
    }
    let fallback = balancer["fallbackTag"]
        .as_str()
        .filter(|s| !s.is_empty() && *s != first)?;
    let mut matches = outbounds
        .iter()
        .enumerate()
        .filter(|(_, outbound)| outbound["tag"] == fallback);
    let (slot, _) = matches.next()?;
    matches.next().is_none().then_some(slot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::create_profile;

    fn overlaid_rules(entry: &ServerEntry, merge: bool) -> Vec<Value> {
        let routes = crate::settings::RoutesSettings {
            corporate_traffic: None,
            proxy_traffic: None,
            merge_subs: Some(merge),
        };
        let settings = crate::settings::CorvexSettings {
            routes: Some(routes),
            ..Default::default()
        };
        let live = create_profile(
            entry,
            &settings,
            &crate::protocol::XrayLogConfig::default(),
            &Default::default(),
            12345,
        )
        .unwrap();
        live["routing"]["rules"].as_array().unwrap().clone()
    }

    fn panel_direct(entry: &ServerEntry, key: &str) -> Vec<String> {
        overlaid_rules(entry, true)
            .iter()
            .skip(1)
            .filter(|rule| rule["outboundTag"] == "direct" && rule["protocol"].is_null())
            .filter_map(|rule| rule[key].as_array())
            .flatten()
            .filter_map(|s| s.as_str().map(str::to_string))
            .collect()
    }

    fn parse_json_subscription(body: &str) -> Option<Vec<ServerEntry>> {
        super::parse_json_subscription(body, |_| {})
    }

    fn balanced_profile() -> Value {
        serde_json::json!({
            "outbounds":[
                {"tag":"edge-1","protocol":"vless","settings":{"address":"a.example","port":443,"id":"a"}},
                {"tag":"direct","protocol":"freedom"},
                {"tag":"backup","protocol":"vless","settings":{"address":"b.example","port":443,"id":"b"},
                    "streamSettings":{"network":"grpc","sockopt":{"dialerProxy":"direct"},
                        "finalmask":{"tcp":[{"type":"fragment","settings":{"length":"10-20"}}]}}}
            ],
            "routing":{"rules":[
                {"type":"field","outboundTag":"direct","ip":["geoip:private"]},
                {"type":"field","network":"tcp,udp","balancerTag":"pool"}
            ],"balancers":[{"tag":"pool","selector":["edge-"],"fallbackTag":"backup"}]}
        })
    }

    #[test]
    fn explicit_fallback_follows_all_primary_profiles_and_keeps_transport_and_rules() {
        let first = balanced_profile();
        let mut second = first.clone();
        second["outbounds"][0]["settings"]["address"] = serde_json::json!("c.example");
        second["outbounds"][2]["settings"]["address"] = serde_json::json!("d.example");
        let entries =
            parse_json_subscription(&serde_json::json!([first, second]).to_string()).unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|e| e.endpoint().unwrap().0)
                .collect::<Vec<_>>(),
            ["a.example", "c.example", "b.example", "d.example"]
        );
        assert_eq!(panel_direct(&entries[2], "ip"), ["geoip:private"]);
        assert_eq!(entries[2].outbound()["streamSettings"]["network"], "grpc");
        assert_eq!(
            entries[2].outbound()["streamSettings"]["sockopt"]["dialerProxy"],
            "direct"
        );
        assert!(entries[2].outbound()["streamSettings"]["finalmask"].is_object());
    }

    #[test]
    fn domain_specific_tcp_rule_does_not_promote_a_backup_to_global_candidate() {
        let mut profile = balanced_profile();
        profile["routing"]["rules"][1]["domain"] = serde_json::json!(["full:only.example"]);
        let entries = parse_json_subscription(&serde_json::json!([profile]).to_string()).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].endpoint().unwrap().0, "a.example");
    }

    #[test]
    fn unusable_or_unrelated_fallback_keeps_the_primary() {
        use serde_json::json;
        for (path, replacement) in [
            ("/routing/balancers/0/fallbackTag", json!(null)),
            ("/routing/balancers/0/fallbackTag", json!("missing")),
            ("/routing/balancers/0/fallbackTag", json!("edge-1")),
            ("/routing/balancers/0/fallbackTag", json!("direct")),
            ("/routing/balancers/0/selector", json!(["other"])),
            ("/routing/rules/1/network", json!("udp")),
            ("/routing/rules/1/balancerTag", json!("other")),
            ("/outbounds/1/tag", json!("backup")),
            ("/outbounds/2/settings/port", json!(99999)),
        ] {
            let mut profile = balanced_profile();
            *profile.pointer_mut(path).unwrap() = replacement;
            let entries = parse_json_subscription(&json!([profile]).to_string()).unwrap();
            assert_eq!(entries.len(), 1, "{path}");
            assert_eq!(entries[0].endpoint().unwrap().0, "a.example");
        }
    }

    #[test]
    fn primary_keeps_the_pool_while_backup_redirects_pool_rules_only() {
        let raw = balanced_profile();
        let entries = parse_json_subscription(&raw.to_string()).unwrap();
        let primary = overlaid_rules(&entries[0], true);
        let backup = overlaid_rules(&entries[1], true);
        assert!(Arc::ptr_eq(&entries[0].profile, &entries[1].profile));
        assert_eq!(primary[2], raw["routing"]["rules"][1]);
        assert_eq!(primary[1], backup[1]);
        assert_eq!(backup[2]["outboundTag"], "backup");
        assert_eq!(backup[2]["network"], "tcp,udp");
        assert!(backup[2].get("balancerTag").is_none());
    }

    #[test]
    fn unknown_protocol_without_an_endpoint_survives_malformed_neighbors() {
        let body = serde_json::json!([null,{"outbounds":[{}]},{
            "outbounds":[{"protocol":"future","settings":{"key":true}}]
        }]);
        let entries = parse_json_subscription(&body.to_string()).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].endpoint().is_none());
        assert_eq!(entries[0].outbound(), &body[2]["outbounds"][0]);
    }

    #[test]
    fn transport_survives_probe_creation_and_replacement() {
        use serde_json::json;
        let mut profile = json!({
            "remarks": "direct",
            "outbounds": [
                {"protocol":"vless", "settings":{"id":"u","address":"example.org","port":443},
                 "streamSettings":{"network":"grpc","security":"tls",
                    "sockopt":{"dialerProxy":"panel","mark":255},
                    "finalmask":{"tcp":[{"type":"fragment","settings":{"length":"10-20"}}]}}},
                {"protocol":"freedom","settings":{},"tag":"panel"}
            ]
        });
        let mut alternative = profile.clone();
        let mask = "/outbounds/0/streamSettings/finalmask/tcp/0/settings/length";
        *alternative.pointer_mut(mask).unwrap() = json!("30-40");
        let entries = parse_json_subscription(&json!([profile, alternative]).to_string()).unwrap();
        assert_eq!(entries.len(), 2);

        let settings = crate::settings::CorvexSettings::default();
        let log = crate::protocol::XrayLogConfig::default();
        let build = |e| create_profile(e, &settings, &log, &Default::default(), 12345).unwrap();
        let first = build(&entries[0]);
        assert_eq!(first.pointer(mask).unwrap(), "10-20");
        let updated = build(&entries[1]);
        let temp =
            crate::health::generate_profile_probe(&updated, entries[1].slot, 12346, false).unwrap();
        let probe: Value =
            serde_json::from_reader(std::fs::File::open(temp.path()).unwrap()).unwrap();
        for config in [updated, probe] {
            assert_eq!(config.pointer(mask).unwrap(), "30-40");
            let stream = &config["outbounds"][0]["streamSettings"];
            assert_eq!(stream["sockopt"], json!({"dialerProxy":"panel","mark":255}));
            assert_eq!(config["outbounds"][1], profile["outbounds"][1]);
        }
        profile["outbounds"][0]["streamSettings"] = json!({"network":"grpc","security":"tls"});
        let plain = parse_json_subscription(&json!([profile]).to_string()).unwrap();
        let cleared = build(&plain[0]);
        assert!(cleared.pointer(mask).is_none());
        assert!(cleared
            .pointer("/outbounds/0/streamSettings/sockopt")
            .is_none());
        assert_eq!(cleared["routing"]["rules"], first["routing"]["rules"]);
        profile["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"] = json!("missing");
        assert!(parse_json_subscription(&profile.to_string())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn duplicate_dialer_targets_are_ambiguous_even_when_identical() {
        let mut profile = balanced_profile();
        let copy = profile["outbounds"][1].clone();
        profile["outbounds"].as_array_mut().unwrap().push(copy);
        assert!(parse_json_subscription(&profile.to_string())
            .unwrap()
            .iter()
            .all(|entry| entry.slot == 0));
    }

    // Sanitized fixture mirroring a real panel response shape: an array
    // of complete xray configs, one per server. Placeholder uuids/hosts only.
    const JSON_SUBS_FIXTURE: &str = r#"[
      {
        "remarks": "Server One",
        "dns": {},
        "inbounds": [],
        "log": {},
        "outbounds": [
          {
            "protocol": "vless",
            "settings": {
              "vnext": [
                {
                  "address": "example.com",
                  "port": 443,
                  "users": [
                    { "id": "00000000-0000-0000-0000-000000000000", "encryption": "none" }
                  ]
                }
              ]
            },
            "streamSettings": { "network": "tcp", "security": "" },
            "tag": "proxy"
          },
          { "protocol": "freedom", "tag": "direct" }
        ],
        "routing": {
          "rules": [
            { "type": "field", "protocol": ["bittorrent"], "outboundTag": "direct" },
            { "type": "field", "ip": ["geoip:private"], "outboundTag": "direct" },
            { "type": "field", "domain": ["geosite:category-ru", "domain:ru", "domain:yandex.com"], "outboundTag": "direct" },
            { "type": "field", "ip": ["geoip:ru"], "outboundTag": "direct" },
            { "type": "field", "domain": ["geosite:meta"], "outboundTag": "proxy" }
          ]
        }
      },
      {
        "remarks": "Server Two",
        "dns": {},
        "inbounds": [],
        "log": {},
        "outbounds": [
          {
            "protocol": "vless",
            "settings": {
              "vnext": [
                {
                  "address": "example.org",
                  "port": 8443,
                  "users": [
                    { "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }
                  ]
                }
              ]
            },
            "streamSettings": { "network": "tcp", "security": "" },
            "tag": "proxy"
          },
          { "protocol": "freedom", "tag": "direct" }
        ],
        "routing": { "rules": [] }
      }
    ]"#;

    #[test]
    fn fixture_parses_to_two_entries() {
        let entries = parse_json_subscription(JSON_SUBS_FIXTURE).unwrap();
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn fixture_params_match_first_entry() {
        let entries = parse_json_subscription(JSON_SUBS_FIXTURE).unwrap();
        let p = &entries[0];
        assert_eq!(p.outbound()["protocol"], "vless");
        assert_eq!(p.endpoint().unwrap().0, "example.com");
        assert_eq!(p.endpoint().unwrap().1, 443);
        assert_eq!(p.profile["remarks"], "Server One");
        assert_eq!(
            p.outbound()["settings"]["vnext"][0]["users"][0]["id"],
            "00000000-0000-0000-0000-000000000000"
        );
    }

    #[test]
    fn fixture_params_match_second_entry() {
        let entries = parse_json_subscription(JSON_SUBS_FIXTURE).unwrap();
        let p = &entries[1];
        assert_eq!(p.outbound()["protocol"], "vless");
        assert_eq!(p.endpoint().unwrap().0, "example.org");
        assert_eq!(p.endpoint().unwrap().1, 8443);
        assert_eq!(p.profile["remarks"], "Server Two");
        assert_eq!(
            p.outbound()["settings"]["vnext"][0]["users"][0]["id"],
            "11111111-1111-1111-1111-111111111111"
        );
    }

    #[test]
    fn direct_domains_exclude_proxy_rule() {
        let entries = parse_json_subscription(JSON_SUBS_FIXTURE).unwrap();
        assert_eq!(
            panel_direct(&entries[0], "domain"),
            vec!["geosite:category-ru", "domain:ru", "domain:yandex.com"]
        );
        assert!(!panel_direct(&entries[0], "domain")
            .iter()
            .any(|d| d == "geosite:meta"));
    }

    #[test]
    fn direct_ips_from_direct_rules_only() {
        let entries = parse_json_subscription(JSON_SUBS_FIXTURE).unwrap();
        assert_eq!(
            panel_direct(&entries[0], "ip"),
            vec!["geoip:private", "geoip:ru"]
        );
    }

    #[test]
    fn second_entry_has_no_direct_rules() {
        let entries = parse_json_subscription(JSON_SUBS_FIXTURE).unwrap();
        assert!(panel_direct(&entries[1], "domain").is_empty());
        assert!(panel_direct(&entries[1], "ip").is_empty());
    }

    #[test]
    fn protocol_rule_with_domain_is_skipped_entirely() {
        let body = r#"[{
            "remarks": "Server",
            "outbounds": [{
                "protocol": "vless",
                "settings": { "vnext": [{ "address": "example.com", "port": 443,
                    "users": [{ "id": "00000000-0000-0000-0000-000000000000", "encryption": "none" }] }] },
                "streamSettings": { "network": "tcp", "security": "" }
            }],
            "routing": { "rules": [
                { "type": "field", "protocol": ["bittorrent"], "domain": ["bt.example.com"], "outboundTag": "direct" }
            ] }
        }]"#;
        let entries = parse_json_subscription(body).unwrap();
        assert!(panel_direct(&entries[0], "domain").is_empty());
    }

    #[test]
    fn base64_body_returns_none() {
        let body = "dmxlc3M6Ly9leGFtcGxl";
        assert!(parse_json_subscription(body).is_none());
    }

    #[test]
    fn empty_json_object_is_not_a_usable_subscription() {
        let body = r#"{"outbounds": []}"#;
        assert!(parse_json_subscription(body).is_none());
    }

    #[test]
    fn array_without_outbounds_key_returns_none() {
        let body = r#"[{"remarks": "Server", "routing": {"rules": []}}]"#;
        assert!(parse_json_subscription(body).is_none());
    }

    #[test]
    fn empty_outbounds_array_entry_is_skipped() {
        let body = r#"[
            { "remarks": "Empty", "outbounds": [] },
            { "remarks": "Good", "outbounds": [{
                "protocol": "vless",
                "settings": { "vnext": [{ "address": "example.com", "port": 443,
                    "users": [{ "id": "00000000-0000-0000-0000-000000000000", "encryption": "none" }] }] },
                "streamSettings": { "network": "tcp", "security": "" }
            }] }
        ]"#;
        let entries = parse_json_subscription(body).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].profile["remarks"].as_str().unwrap_or(""), "Good");
    }

    #[test]
    fn mixed_array_one_entry_missing_outbounds_preserves_valid_peer() {
        let body = r#"[
            { "remarks": "Good", "outbounds": [{ "protocol": "vless" }] },
            { "remarks": "NoOutbounds" }
        ]"#;
        let entries = parse_json_subscription(body).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].profile["remarks"], "Good");
    }

    #[test]
    fn outbounds_non_array_returns_none() {
        let body = r#"[{"remarks": "Server", "outbounds": 5}]"#;
        assert!(parse_json_subscription(body).is_none());
    }

    #[test]
    fn empty_top_level_array_returns_some_empty() {
        let entries = parse_json_subscription("[]").unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn non_string_domain_entries_dropped_non_string_remarks_falls_back() {
        let body = r#"[{
            "remarks": 123,
            "outbounds": [{
                "protocol": "vless",
                "settings": { "vnext": [{ "address": "example.com", "port": 443,
                    "users": [{ "id": "00000000-0000-0000-0000-000000000000", "encryption": "none" }] }] },
                "streamSettings": { "network": "tcp", "security": "" }
            }],
            "routing": { "rules": [
                { "type": "field", "domain": ["domain:ru", 42], "outboundTag": "direct" }
            ] }
        }]"#;
        let entries = parse_json_subscription(body).unwrap();
        assert_eq!(panel_direct(&entries[0], "domain"), vec!["domain:ru"]);
        assert_eq!(entries[0].profile["remarks"].as_str().unwrap_or(""), "");
    }

    #[test]
    fn unparseable_entry_is_skipped_others_kept() {
        let body = r#"[
            { "remarks": "Bad", "outbounds": [{ "protocol": "freedom", "settings": {} }] },
            { "remarks": "Good", "outbounds": [{
                "protocol": "vless",
                "settings": { "vnext": [{ "address": "example.com", "port": 443,
                    "users": [{ "id": "00000000-0000-0000-0000-000000000000", "encryption": "none" }] }] },
                "streamSettings": { "network": "tcp", "security": "" }
            }] }
        ]"#;
        let entries = parse_json_subscription(body).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].profile["remarks"].as_str().unwrap_or(""), "Good");
    }
}
