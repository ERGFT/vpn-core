// SPDX-License-Identifier: GPL-3.0-or-later
use reality_core::app::config::Config;
use serde_json::{json, Value};

fn legacy() -> Value {
    json!({
        "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":0}],
        "outbounds":[{"type":"direct","tag":"plain"}],
        "route":{"domain_strategy":"ip_if_non_match","rules":[{"ip_is_private":true,"invert":true,"outbound":"plain"}],"final":"plain"}
    })
}

fn reject(c: Value, reason: &str) {
    let Err(error) = Config::parse(&c.to_string()) else {
        panic!("invalid config accepted");
    };
    let error = error.to_string();
    assert!(!error.contains("private-placeholder"));
    assert!(error.contains(reason), "expected {reason}, got {error}");
}

#[test]
fn legacy_singbox_and_xray_keep_outbound_routes() {
    let cfg = Config::parse(&legacy().to_string()).unwrap();
    assert_eq!(cfg.route.final_.as_deref(), Some("plain"));
    assert_eq!(cfg.route.rules[0].outbound, "plain");
    assert!(cfg.route.rules[0].invert);
    let x = Config::parse(r#"{"outbounds":[{"protocol":"freedom","tag":"free"}]}"#).unwrap();
    assert_eq!(x.outbounds[0].tag, "free");
}

#[test]
fn xray_rejects_tunnels() {
    reject(
        json!({"outbounds":[{"protocol":"freedom","tag":"free"}],"tunnels":[]}),
        "Xray",
    );
}

#[cfg(not(feature = "multi-tunnel"))]
#[test]
fn disabled_feature_rejects_key_even_if_empty() {
    for tunnels in [json!([{"tag":"work"}]), json!([]), Value::Null] {
        let mut c = legacy();
        c["tunnels"] = tunnels;
        reject(c, "multi-tunnel");
    }
}

#[cfg(feature = "multi-tunnel")]
mod enabled {
    use super::*;
    use reality_core::app::{config::Resolve, App};

    fn valid() -> Value {
        let mut c = legacy();
        c["dns"] =
            json!({"servers":[{"type":"udp","tag":"real","server":"192.0.2.1","detour":"plain"}]});
        c["tunnels"] = json!([{"tag":"work","outbound":"plain","dns":"real","resolve":"local"}]);
        c["route"] =
            json!({"rules":[{"domain":"example.org","tunnel":"work"}],"final_tunnel":"work"});
        c
    }

    #[test]
    fn local_tunnel_parses_but_cannot_fall_back_to_legacy_runtime() {
        let cfg = Config::parse(&valid().to_string()).unwrap();
        assert_eq!(cfg.route.tunnels[0].resolve, Resolve::Local);
        assert_eq!(cfg.route.final_tunnel.as_deref(), Some("work"));
        assert_eq!(cfg.route.rules[0].tunnel.as_deref(), Some("work"));
        let e = App::build(&cfg).err().unwrap().to_string();
        assert!(e.contains("validation only"), "{e}");
    }

    #[cfg(feature = "hysteria2")]
    #[test]
    fn specification_example() {
        let cfg = Config::parse(
            r#"{
  "inbounds": [{"type": "tun", "tag": "tun-in"}],
  "outbounds": [
    {"type": "vless", "tag": "vless-de", "server": "de.example.net", "server_port": 443,
     "uuid": "11111111-1111-4111-8111-111111111111", "tls": {"enabled": true}},
    {"type": "hysteria2", "tag": "hy2-fi", "server": "fi.example.net", "server_port": 443,
     "password": "private-placeholder", "tls": {"enabled": true}},
    {"type": "direct", "tag": "direct"}
  ],
  "dns": {
    "servers": [
      {"type": "https", "tag": "dns-de", "server": "1.1.1.1", "detour": "vless-de"},
      {"type": "https", "tag": "dns-fi", "server": "9.9.9.9", "detour": "hy2-fi"},
      {"type": "udp", "tag": "boot", "server": "77.88.8.8", "detour": "direct"},
      {"type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15"}
    ],
    "bootstrap": "boot",
    "final": "fake"
  },
  "tunnels": [
    {"tag": "work", "outbound": "vless-de", "dns": "dns-de", "resolve": "remote"},
    {"tag": "media", "outbound": "hy2-fi", "dns": "dns-fi", "resolve": "remote"}
  ],
  "route": {
    "rules": [
      {"protocol": "dns", "action": "hijack-dns"},
      {"domain_suffix": ["corp.example"], "tunnel": "work"},
      {"user_id": [10001], "tunnel": "media"}
    ],
    "final_tunnel": "work"
  }
}"#,
        )
        .unwrap();
        assert_eq!(cfg.route.tunnels.len(), 2);
        assert_eq!(cfg.route.tunnels[1].resolve, Resolve::Remote);
        assert_eq!(cfg.route.tunnels[1].dns_server, "dns-fi");
        assert_eq!(cfg.route.rules[2].tunnel.as_deref(), Some("media"));
    }

    #[test]
    fn duplicate_tags() {
        for (path, reason) in [
            ("/tunnels", "duplicate tunnel"),
            ("/outbounds", "duplicate outbound"),
            ("/dns/servers", "duplicate DNS"),
        ] {
            let mut c = valid();
            let list = c.pointer_mut(path).unwrap().as_array_mut().unwrap();
            list.push(list[0].clone());
            reject(c, reason);
        }
    }

    #[test]
    fn unknown_references() {
        for path in [
            "/route/final_tunnel",
            "/route/rules/0/tunnel",
            "/tunnels/0/outbound",
            "/tunnels/0/dns",
            "/dns/servers/0/detour",
        ] {
            let mut c = valid();
            *c.pointer_mut(path).unwrap() = json!("missing");
            reject(c, "missing: unknown");
        }
        for field in ["bootstrap", "final"] {
            let mut c = valid();
            c["dns"][field] = json!("absent");
            reject(c, "absent: unknown DNS");
        }
        for route in [
            json!({"final":"absent"}),
            json!({"rules":[{"outbound":"absent"}]}),
        ] {
            let mut c = valid();
            c["route"] = route;
            reject(c, "absent: unknown outbound");
        }
        let mut c = valid();
        c["route"]["resolver"] = json!("absent");
        reject(c, "absent: unknown DNS");
        let mut c = valid();
        c.as_object_mut().unwrap().remove("tunnels");
        reject(c, "work: unknown tunnel");
    }

    #[test]
    fn prohibited_exits_including_nested_detours() {
        for kind in ["selector", "urltest", "fallback", "dns", "block"] {
            for depth in [0, 2] {
                let mut c = valid();
                let list = c["outbounds"].as_array_mut().unwrap();
                let mut exit = json!({"type":kind,"tag":"bad"});
                if !matches!(kind, "block" | "dns") {
                    exit["outbounds"] = json!(["plain"]);
                }
                list.push(exit);
                let mut tag = "bad".to_string();
                for i in 0..depth {
                    let name = format!("hop{i}");
                    list.push(json!({"type":"http","tag":name,"server":"192.0.2.2","server_port":80,"detour":tag}));
                    tag = name;
                }
                c["tunnels"][0]["outbound"] = json!(tag);
                c["dns"]["servers"][0]["detour"] = json!(tag);
                reject(c, "prohibited tunnel outbound bad");
            }
        }
    }

    #[test]
    fn direct_requires_local_and_resolve_is_explicit() {
        let mut c = valid();
        c["tunnels"][0]["resolve"] = json!("remote");
        reject(c.clone(), "work: direct requires local");
        c["tunnels"][0]["resolve"] = json!("private-placeholder");
        reject(c.clone(), "work: expected local or remote");
        c["tunnels"][0].as_object_mut().unwrap().remove("resolve");
        reject(c, "work: expected local or remote");
    }

    #[test]
    fn dns_needs_real_matching_detour() {
        for server in [
            json!({"type":"fakeip","tag":"real","detour":"plain","inet4_range":"198.18.0.0/15"}),
            json!({"type":"local","tag":"real","detour":"plain"}),
            json!({"type":"udp","tag":"real","server":"192.0.2.2"}),
            json!({"type":"udp","tag":"real","server":"192.0.2.2","detour":"other"}),
        ] {
            let mut c = valid();
            c["outbounds"]
                .as_array_mut()
                .unwrap()
                .push(json!({"type":"direct","tag":"other"}));
            c["dns"]["servers"][0] = server;
            reject(c, "work: DNS real");
        }
    }

    #[test]
    fn rule_actions_are_exclusive() {
        let mut c = valid();
        c["route"]["rules"][0]["outbound"] = json!("plain");
        reject(c, "work: conflicts");
    }

    #[test]
    fn final_actions_are_exclusive() {
        let mut c = valid();
        c["route"]["final"] = json!("plain");
        reject(c, "final conflicts with final_tunnel");
    }

    #[test]
    fn second_pass_needs_real_resolver() {
        let mut c = valid();
        c["route"]["domain_strategy"] = json!("ip_if_non_match");
        reject(c.clone(), "requires route.resolver");
        c["route"]["resolver"] = json!("real");
        Config::parse(&c.to_string()).unwrap();
        c["dns"]["servers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}));
        c["route"]["resolver"] = json!("fake");
        reject(c, "route.resolver cannot use fakeip");
    }

    #[test]
    fn invert_only_for_non_ip_conditions() {
        let mut c = valid();
        c["route"]["rules"][0]["invert"] = json!(true);
        Config::parse(&c.to_string()).unwrap();
        for (key, value) in [
            ("ip_cidr", json!("192.0.2.0/24")),
            ("ip_is_private", json!(true)),
            ("geoip", json!("de")),
        ] {
            let mut c = c.clone();
            c["route"]["rules"][0][key] = value;
            reject(c, "work: invert with IP");
        }
    }

    #[test]
    fn invert_checked_after_rule_set_expansion() {
        let path = std::env::temp_dir().join(format!("vpn-core-ip-{}.json", std::process::id()));
        let mut c = valid();
        c["route"]["rule_set"] =
            json!([{"type":"local","format":"source","tag":"ips","path":path}]);
        c["route"]["rules"][0] = json!({"rule_set":["ips"],"invert":true,"tunnel":"work"});
        let cfg = Config::parse(&c.to_string()).unwrap();
        std::fs::write(
            &path,
            r#"{"version":2,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}"#,
        )
        .unwrap();
        let result = App::build(&cfg);
        std::fs::remove_file(path).unwrap();
        let e = result.err().unwrap().to_string();
        assert!(e.contains("work: invert with IP"), "{e}");
    }

    #[test]
    fn bootstrap_needs_direct_udp_ip() {
        let mut c = valid();
        c["dns"]["bootstrap"] = json!("real");
        Config::parse(&c.to_string()).unwrap();
        for (field, value) in [("type", json!("https")), ("detour", Value::Null)] {
            let mut c = c.clone();
            c["dns"]["servers"][0][field] = value;
            reject(c, "real: dns.bootstrap");
        }
        // The upstream parser already requires an IP literal for UDP.
        c["dns"]["servers"][0]["server"] = json!("dns.example.org");
        reject(c, "real: invalid DNS address");
    }

    #[test]
    fn detour_cycle_cannot_bypass_exit_check() {
        let mut c = valid();
        c["outbounds"] = json!([
            {"type":"http","tag":"plain","server":"192.0.2.2","server_port":80,"detour":"hop"},
            {"type":"http","tag":"hop","server":"192.0.2.3","server_port":80,"detour":"plain"}
        ]);
        reject(c, "work: detour cycle");
    }

    #[test]
    fn tun_requires_fakeip() {
        let mut c = valid();
        c["inbounds"] = json!([{"type":"tun","tag":"tun-in"}]);
        reject(c, "TUN with tunnels requires fakeip");
    }

    #[test]
    fn clash_cannot_default_to_bypass() {
        for mode in ["global", "direct"] {
            let mut c = valid();
            c["experimental"] =
                json!({"clash_api":{"external_controller":"127.0.0.1:9090","default_mode":mode}});
            reject(c, "Clash rule mode");
        }
    }
}
