//! A subscription is a complete Xray document, not a proxy URI. Keep outbound
//! definitions and tag references together, assigning only Corvex-owned values.
use crate::{dns, jsonsubs::ServerEntry, protocol, settings::CorvexSettings, traffic};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};

/// Distinguish generated profiles from editable URI configs on the next start.
/// Xray accepts ruleTag as an opaque name.
pub const PROFILE_RULE: &str = "corvex-profile-private-direct";

pub fn create_profile(
    entry: &ServerEntry,
    settings: &CorvexSettings,
    log: &protocol::XrayLogConfig,
    dns_mappings: &BTreeMap<String, String>,
    port: u16,
) -> Result<Value> {
    let mut profile = (*entry.profile).clone();
    ensure!(profile.is_object(), "profile must be an object");
    for key in ["log", "dns", "routing"] {
        ensure!(
            profile.get(key).is_none_or(Value::is_object),
            "{key} must be an object"
        );
    }
    for path in ["/dns/servers", "/routing/rules", "/routing/balancers"] {
        ensure!(
            profile.pointer(path).is_none_or(Value::is_array),
            "{path} must be an array"
        );
    }
    for service in ["api", "metrics"] {
        if let Some(listen) = profile[service]["listen"].as_str() {
            ensure!(
                listen.is_empty()
                    || listen
                        .parse::<std::net::SocketAddr>()
                        .is_ok_and(|addr| addr.ip().is_loopback()),
                "non-local {service} listener"
            );
        }
    }
    overlay_inbound(&mut profile, port)?;
    let logging = profile
        .as_object_mut()
        .context("profile must be an object")?
        .entry("log")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("log must be an object")?;
    logging.insert("access".into(), json!(log.access));
    logging.insert("error".into(), json!(log.error));
    if settings
        .log
        .as_ref()
        .and_then(|l| l.xray.as_ref())
        .and_then(|x| x.loglevel.as_ref())
        .is_some()
        || !logging.contains_key("loglevel")
    {
        logging.insert("loglevel".into(), json!(log.loglevel));
    }

    let outbounds = profile["outbounds"]
        .as_array_mut()
        .context("outbounds must be an array")?;
    let mut tags = HashSet::new();
    let mut bypass = HashSet::new();
    for ob in outbounds.iter() {
        ensure!(ob.is_object(), "invalid outbound");
        if let Some(tag) = ob["tag"].as_str().filter(|s| !s.is_empty()) {
            ensure!(tags.insert(tag.to_string()), "duplicate outbound tag");
            if ob["protocol"] == "freedom" {
                bypass.insert(tag.to_string());
            }
        }
    }

    let selected = outbounds
        .get_mut(entry.slot)
        .context("missing selected outbound")?;
    if selected["tag"].is_null() || selected["tag"] == "" {
        selected["tag"] = json!(available_tag(&tags, "proxy"));
    }
    let proxy = selected["tag"]
        .as_str()
        .context("invalid proxy tag")?
        .to_owned();
    tags.insert(proxy.clone());
    let direct = if outbounds
        .iter()
        .any(|ob| ob["tag"] == "direct" && protocol::is_plain_freedom(ob))
    {
        "direct".to_string()
    } else {
        let tag = available_tag(&tags, "direct");
        outbounds.push(json!({"protocol":"freedom","tag":tag}));
        tag
    };
    bypass.insert(direct.clone());

    let routes = settings.routes.as_ref();
    let merge = routes.and_then(|r| r.merge_subs) == Some(true);
    let mut local = traffic::build_routing_rules(
        routes
            .and_then(|r| r.corporate_traffic.as_deref())
            .unwrap_or_default(),
        routes
            .and_then(|r| r.proxy_traffic.as_deref())
            .unwrap_or_default(),
        "proxy",
        &[],
        &[],
    );
    local[0]["ruleTag"] = json!(PROFILE_RULE);
    // Translate both tags in a single pass so a proxy called "direct" cannot
    // intercept private destinations, or vice versa.
    for rule in &mut local {
        rule["outboundTag"] = if rule["outboundTag"] == "direct" {
            json!(direct)
        } else {
            json!(proxy)
        };
    }
    if !dns_mappings.is_empty() {
        let (mut servers, rule) = dns::corporate_entries(dns_mappings, &direct);
        let remote = array_at(&mut profile, "dns", "servers")?;
        servers.append(remote);
        *remote = servers;
        local.insert(1, rule);
    }

    let rules = array_at(&mut profile, "routing", "rules")?;
    ensure!(
        rules.iter().all(Value::is_object),
        "routing.rules must contain objects"
    );
    if entry.slot != 0 {
        // Keep the balancer and its other dependencies. Override only the
        // selected pool's rules when its explicit fallback won the probe.
        let pool = entry
            .profile
            .pointer("/routing/balancers/0/tag")
            .and_then(Value::as_str)
            .context("missing fallback balancer tag")?;
        for rule in rules.iter_mut().filter(|r| r["balancerTag"] == pool) {
            let rule = rule.as_object_mut().context("invalid balancer rule")?;
            rule.remove("balancerTag");
            rule.insert("outboundTag".into(), json!(proxy));
        }
    }
    // A selector matches outbound tag prefixes, including a freedom tag
    // generated above. A fallback can also bypass the proxy independently
    // of the selector. Filter the rules only after pinning a winning backup.
    if !merge {
        let direct_pools: HashSet<_> = entry.profile["routing"]["balancers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|balancer| may_bypass(balancer, &bypass))
            .filter_map(|balancer| balancer["tag"].as_str())
            .collect();
        rules.retain(|rule| {
            !rule["outboundTag"]
                .as_str()
                .is_some_and(|tag| bypass.contains(tag))
                && !rule["balancerTag"]
                    .as_str()
                    .is_some_and(|tag| direct_pools.contains(tag))
        });
    }
    local.append(rules);
    *rules = local;
    Ok(profile)
}

fn may_bypass(balancer: &Value, bypass: &HashSet<String>) -> bool {
    balancer["fallbackTag"]
        .as_str()
        .is_some_and(|tag| bypass.contains(tag))
        || balancer["selector"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|prefix| bypass.iter().any(|tag| tag.starts_with(prefix)))
}

fn available_tag(tags: &HashSet<String>, base: &str) -> String {
    let mut tag = base.to_owned();
    while tags.contains(&tag) {
        tag.push('_');
    }
    tag
}

/// Never expose an extra listener or run a panel-provided tunnel device.
/// Keep the SOCKS tag, sniffing and protocol extensions used by routing.
fn overlay_inbound(profile: &mut Value, port: u16) -> Result<()> {
    let inbound = profile
        .get("inbounds")
        .map(|v| v.as_array().context("inbounds must be an array"))
        .transpose()?
        .and_then(|a| a.iter().find(|ib| ib["protocol"] == "socks"));
    let mut socks = inbound.cloned().unwrap_or_else(|| {
        json!({
            "protocol":"socks", "tag":"socks",
            "sniffing":{"enabled":true, "destOverride":["http","tls","quic"], "routeOnly":true}
        })
    });
    socks["listen"] = json!("127.0.0.1");
    socks["port"] = json!(port);
    let options = socks
        .as_object_mut()
        .context("invalid SOCKS inbound")?
        .entry("settings")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("invalid SOCKS settings")?;
    options.insert("auth".into(), json!("noauth"));
    options.insert("udp".into(), json!(true));
    options.remove("accounts");
    profile["inbounds"] = json!([socks]);
    Ok(())
}

fn array_at<'a>(profile: &'a mut Value, section: &str, key: &str) -> Result<&'a mut Vec<Value>> {
    profile
        .as_object_mut()
        .context("profile must be an object")?
        .entry(section)
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .with_context(|| format!("{section} must be an object"))?
        .entry(key)
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .with_context(|| format!("{section}.{key} must be an array"))
}

/// A newly downloaded profile is authoritative; never patch a stale on-disk
/// subscription in place or retain old credentials from another provider.
pub fn write_profile(path: &std::path::Path, document: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        crate::config::create_dir_restricted(parent)?;
    }
    crate::config::write_restricted(path, &serde_json::to_string_pretty(document)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsonsubs::parse_json_subscription;
    use crate::settings::RoutesSettings;

    fn sample() -> Value {
        json!({
            "future":{"keys":[1,false,null,{"a":"b"}]},
            "inbounds":[{"protocol":"socks","tag":"local","listen":"0.0.0.0","port":9999,
                "settings":{"auth":"password","accounts":[{}],"future":true},
                "sniffing":{"extra":"unchanged"}},
                {"protocol":"http","listen":"0.0.0.0","port":10000}],
            "outbounds":[
                {"protocol":"future-protocol","tag":"edge", "settings":{"future":[3,4]},
                 "streamSettings":{"network":"unknown", "unknownSettings":{"nested":[{"keep":true}]}}},
                {"protocol":"freedom","tag":"direct","settings":{}},
                {"protocol":"freedom","tag":"alt","settings":{"domainStrategy":"UseIP"}},
                {"protocol":"blackhole","tag":"drop"}
            ],
            "dns":{"hosts":{"domain:ex.org":"localhost"},"servers":["1.1.1.1",{"newKey":123}]},
            "routing":{"domainMatcher":"hybrid","rules":[
                {"type":"field","outboundTag":"alt","domain":["domain:corp.example"],"ip":["geoip:ru"],"extra":1},
                {"type":"field","outboundTag":"drop","domain":["geosite:bad"]},
                {"type":"field","network":"tcp,udp","balancerTag":"pool"}
            ],"balancers":[{"tag":"pool","selector":["edge-"]}]},
            "observatory":{"subjectSelector":["edge-"]},
            "log":{"access":"/panel/path","error":"/panel/path","loglevel":"debug","other":false}
        })
    }

    fn overlay(raw: &Value, s: &CorvexSettings) -> Result<Value> {
        let entries = parse_json_subscription(&raw.to_string(), |_| {}).unwrap();
        let log = crate::build_xray_log_config(s);
        create_profile(
            &entries[0],
            s,
            &log,
            &s.corporate_dns.clone().unwrap_or_default(),
            12345,
        )
    }

    #[test]
    fn unknown_fields_and_graph_survive_both_probe_and_live_overlay() {
        let raw = sample();
        let live = overlay(&raw, &CorvexSettings::default()).unwrap();
        let file = crate::health::generate_profile_probe(&live, 0, 32000, false).unwrap();
        let probe: Value = serde_json::from_slice(&std::fs::read(file.path()).unwrap()).unwrap();
        assert_eq!(live["inbounds"][0]["port"], 12345);
        assert_eq!(probe["inbounds"][0]["port"], 32000);
        for cfg in [&live, &probe] {
            for key in ["outbounds", "observatory", "future", "dns"] {
                assert_eq!(cfg[key], raw[key]);
            }
            assert_eq!(cfg["routing"]["balancers"], raw["routing"]["balancers"]);
            assert_eq!(cfg["routing"]["domainMatcher"], "hybrid");
            assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 1);
            let socks = &cfg["inbounds"][0];
            assert_eq!(socks["listen"], "127.0.0.1");
            assert_eq!(socks["tag"], "local");
            assert_eq!(socks["sniffing"], raw["inbounds"][0]["sniffing"]);
            assert_eq!(socks["settings"]["future"], true);
            assert!(socks["settings"].get("accounts").is_none());
        }
        let mut comparable = probe;
        assert_eq!(
            comparable["routing"]["rules"]
                .as_array_mut()
                .unwrap()
                .remove(0),
            json!({"type":"field","network":"tcp","inboundTag":["local"],"outboundTag":"edge"})
        );
        comparable["inbounds"][0]["port"] = json!(12345);
        comparable["log"] = live["log"].clone();
        assert_eq!(live, comparable);
    }

    fn routes(merge: bool) -> CorvexSettings {
        CorvexSettings {
            routes: Some(RoutesSettings {
                proxy_traffic: Some(vec!["work.example".into()]),
                corporate_traffic: Some(vec!["intranet.example".into()]),
                merge_subs: Some(merge),
            }),
            corporate_dns: Some(BTreeMap::from([("corp.example".into(), "10.0.0.5".into())])),
            ..Default::default()
        }
    }

    #[test]
    fn probe_precedes_subscription_bypass_and_targets_the_selected_fallback() {
        let mut raw = sample();
        raw["outbounds"][3] = json!({"tag":"spare","protocol":"future"});
        raw["routing"]["balancers"][0] =
            json!({"tag":"pool","selector":["edge"],"fallbackTag":"spare"});
        raw["routing"]["rules"] = json!([
            {"type":"field","domain":["full:www.gstatic.com"], "outboundTag":"alt"},
            {"type":"field","network":"tcp,udp","balancerTag":"pool"}
        ]);
        let entries = parse_json_subscription(&raw.to_string(), |_| {}).unwrap();
        assert_eq!(entries.len(), 2);
        for (entry, tag) in entries.iter().zip(["edge", "spare"]) {
            let live = create_profile(
                entry,
                &routes(true),
                &Default::default(),
                &Default::default(),
                12345,
            )
            .unwrap();
            let original = live.clone();
            let file =
                crate::health::generate_profile_probe(&live, entry.slot, 32000, false).unwrap();
            let probe: Value =
                serde_json::from_slice(&std::fs::read(file.path()).unwrap()).unwrap();
            let rules = probe["routing"]["rules"].as_array().unwrap();
            assert_eq!(
                rules[0],
                json!({"type":"field","network":"tcp","inboundTag":["local"],"outboundTag":tag})
            );
            assert_eq!(
                rules[1..],
                original["routing"]["rules"].as_array().unwrap()[..]
            );
            assert!(rules.iter().any(|r| r["outboundTag"] == "alt"));
            assert_eq!(live, original);
        }
    }

    #[test]
    fn invalid_probe_tags_or_missing_rules_fail_closed() {
        let mut live = overlay(&sample(), &Default::default()).unwrap();
        let generate =
            |value: &Value, slot| crate::health::generate_profile_probe(value, slot, 32000, false);
        assert!(generate(&live, usize::MAX).is_err());
        assert!(generate(&live, 1).is_err(), "freedom is not a proxy");
        for path in [
            "/inbounds/0/tag",
            "/inbounds/0/protocol",
            "/outbounds/0/tag",
            "/routing/rules",
        ] {
            let mut bad = live.clone();
            *bad.pointer_mut(path).unwrap() = json!(123);
            assert!(generate(&bad, 0).is_err(), "{path}");
        }
        live["inbounds"][0].as_object_mut().unwrap().remove("tag");
        let file = generate(&live, 0).unwrap();
        let probe: Value = serde_json::from_slice(&std::fs::read(file.path()).unwrap()).unwrap();
        assert_eq!(
            probe["routing"]["rules"][0]["inboundTag"][0],
            probe["inbounds"][0]["tag"]
        );
        assert!(probe["inbounds"][0]["tag"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert!(live["inbounds"][0].get("tag").is_none());
    }

    #[test]
    fn direct_opt_out_filters_freedom_aliases_and_keeps_other_rules() {
        let raw = sample();
        let live = overlay(&raw, &routes(false)).unwrap();
        let rules = live["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], "direct");
        assert_eq!(rules[1]["ruleTag"], "corporate-dns");
        assert_eq!(rules[2]["domain"][0], "domain:intranet.example");
        assert_eq!(rules[3]["outboundTag"], "edge");
        assert_eq!(rules[3]["domain"][0], "domain:work.example");
        assert_eq!(rules[4..], raw["routing"]["rules"].as_array().unwrap()[1..]);
        assert_eq!(live["dns"]["servers"][0]["address"], "10.0.0.5");
        assert_eq!(
            live["dns"]["servers"].as_array().unwrap()[1..],
            raw["dns"]["servers"].as_array().unwrap()[..]
        );
        assert_eq!(live["dns"]["hosts"], raw["dns"]["hosts"]);
    }

    #[test]
    fn direct_opt_out_filters_balancer_prefix_and_fallback_but_preserves_the_graph() {
        let mut raw = sample();
        raw["routing"]["balancers"] = json!([
            {"tag":"alias","selector":["edge","al"]},
            {"tag":"backup","selector":["edge"],"fallbackTag":"alt"},
            {"tag":"safe","selector":["edge"],"fallbackTag":"edge"}
        ]);
        raw["routing"]["rules"] = json!([
            {"balancerTag":"alias","network":"udp"},
            {"balancerTag":"backup","network":"tcp"},
            {"balancerTag":"safe","network":"tcp"}
        ]);
        for merge in [false, true] {
            let live = overlay(&raw, &routes(merge)).unwrap();
            assert_eq!(live["routing"]["balancers"], raw["routing"]["balancers"]);
            let expected = if merge { 0 } else { 2 };
            assert_eq!(
                live["routing"]["rules"].as_array().unwrap()[4..],
                raw["routing"]["rules"].as_array().unwrap()[expected..]
            );
        }
    }

    #[test]
    fn generated_freedom_is_filtered_but_an_explicit_proxy_fallback_is_usable() {
        let mut raw = sample();
        raw["outbounds"][1] = json!({"tag":"direct","protocol":"blackhole"});
        raw["outbounds"][2] = json!({"tag":"spare","protocol":"future"});
        raw["routing"]["balancers"][0] =
            json!({"tag":"pool","selector":["edge","direct_"],"fallbackTag":"spare"});
        let entries = parse_json_subscription(&raw.to_string(), |_| {}).unwrap();
        assert_eq!(entries.len(), 2);
        let primary = overlay(&raw, &CorvexSettings::default()).unwrap();
        assert_eq!(primary["routing"]["rules"][0]["outboundTag"], "direct_");
        assert!(primary["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule["balancerTag"] != "pool"));
        let backup = create_profile(
            &entries[1],
            &Default::default(),
            &Default::default(),
            &Default::default(),
            12345,
        )
        .unwrap();
        let rule = backup["routing"]["rules"]
            .as_array()
            .unwrap()
            .last()
            .unwrap();
        assert_eq!(rule["outboundTag"], "spare");
        assert!(rule.get("balancerTag").is_none());
    }

    #[test]
    fn direct_opt_in_keeps_original_match_conditions_after_local_rules() {
        let raw = sample();
        let live = overlay(&raw, &routes(true)).unwrap();
        assert_eq!(
            live["routing"]["rules"].as_array().unwrap()[4..],
            raw["routing"]["rules"].as_array().unwrap()[..]
        );
    }

    #[test]
    fn generated_proxy_tag_does_not_capture_a_panel_dialer_or_its_routes() {
        let raw = json!({
            "outbounds":[
                {"protocol":"future","streamSettings":{"sockopt":{"dialerProxy":"proxy"}}},
                {"protocol":"future-dialer","tag":"proxy","settings":{"v2":[null,{"flag":false}]}}
            ],
            "routing":{"rules":[{"type":"field","outboundTag":"proxy","port":"443"}]}
        });
        let live = overlay(&raw, &routes(false)).unwrap();
        let selected = &live["outbounds"][0];
        let tag = selected["tag"].as_str().unwrap();
        assert!(!tag.is_empty() && tag != "proxy");
        let probe_file = crate::health::generate_profile_probe(&live, 0, 32000, false).unwrap();
        let probe: Value =
            serde_json::from_slice(&std::fs::read(probe_file.path()).unwrap()).unwrap();
        assert_eq!(probe["routing"]["rules"][0]["outboundTag"], tag);
        assert_eq!(probe["outbounds"], live["outbounds"]);
        assert_eq!(
            selected["streamSettings"]["sockopt"]["dialerProxy"],
            "proxy"
        );
        assert_eq!(live["outbounds"][1], raw["outbounds"][1]);
        let rules = live["routing"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|rule| rule["outboundTag"] == tag));
        assert_eq!(rules.last().unwrap(), &raw["routing"]["rules"][0]);
    }

    #[test]
    fn unsafe_inbounds_are_replaced_with_one_loopback_socks_by_default() {
        let raw = json!({
            "outbounds":[{"protocol":"future","tag":"edge"}],
            "inbounds":[{"protocol":"tun"},{"protocol":"http","listen":"::","port":8888}]
        });
        let live = overlay(&raw, &CorvexSettings::default()).unwrap();
        assert_eq!(live["inbounds"].as_array().unwrap().len(), 1);
        let socks = &live["inbounds"][0];
        assert_eq!(socks["protocol"], "socks");
        assert_eq!(socks["listen"], "127.0.0.1");
        assert_eq!(socks["port"], 12345);
        assert_eq!(socks["settings"]["auth"], "noauth");
    }

    #[test]
    fn conflicting_direct_tag_never_receives_local_bypass_traffic() {
        let mut raw = sample();
        raw["outbounds"][0]["tag"] = json!("direct");
        raw["outbounds"][1]["tag"] = json!("bypass");
        let live = overlay(&raw, &routes(false)).unwrap();
        let rules = &live["routing"]["rules"];
        assert_eq!(rules[0]["outboundTag"], "direct_");
        assert_eq!(rules[1]["outboundTag"], "direct_");
        assert_eq!(rules[2]["outboundTag"], "direct_");
        assert_eq!(rules[3]["outboundTag"], "direct");
        let outbound = live["outbounds"].as_array().unwrap().last().unwrap();
        assert_eq!(outbound["tag"], "direct_");
        assert!(protocol::is_plain_freedom(outbound));
    }

    #[test]
    fn bad_panel_section_errors_are_bounded_and_do_not_panic() {
        for pointer in [
            "/log",
            "/dns",
            "/routing",
            "/routing/rules",
            "/dns/servers",
            "/inbounds",
            "/inbounds/0/settings",
            "/outbounds/1",
        ] {
            let mut raw = sample();
            *raw.pointer_mut(pointer).unwrap() = json!("secret");
            let err = overlay(&raw, &routes(true)).unwrap_err();
            assert!(!err.to_string().contains("secret"));
        }
    }

    #[test]
    fn replacing_profiles_then_switching_to_uri_drops_stale_data() {
        let dir = crate::config::test_tempdir();
        let path = dir.path().join("config.json");
        let mut raw = sample();
        let settings = CorvexSettings::default();
        write_profile(&path, &overlay(&raw, &settings).unwrap()).unwrap();
        raw.as_object_mut().unwrap().remove("observatory");
        raw["outbounds"][0]["settings"] = json!({"different":true});
        let next = overlay(&raw, &settings).unwrap();
        write_profile(&path, &next).unwrap();
        let reread = || serde_json::from_slice::<Value>(&std::fs::read(&path).unwrap()).unwrap();
        let updated = reread();
        assert_eq!(updated, next);
        assert!(updated.get("observatory").is_none());
        let params = protocol::parse_uri("vless://u@uri.example:443?encryption=none").unwrap();
        crate::write_xray_config(&path, &params, 21080, &[], &Default::default()).unwrap();
        let uri = reread();
        assert!(uri.get("future").is_none());
        assert_eq!(uri["outbounds"][0]["protocol"], "vless");
        assert_eq!(uri["inbounds"][0]["port"], 21080);
        assert!(uri["routing"].get("balancers").is_none());
    }
}
