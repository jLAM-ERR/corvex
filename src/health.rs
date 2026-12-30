use crate::protocol::ProxyParams;
use anyhow::{bail, Context, Result};
use log::{debug, info};
use rand::Rng;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::process::{Child, ExitStatus, Stdio};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

const CHECK_URL: &str = "http://www.gstatic.com/generate_204";

/// Find a free port for temporary xray health check instances.
fn find_free_port(children: &HashMap<u16, Child>) -> Result<u16> {
    let mut rng = rand::rng();
    for _ in 1..=100 {
        let port = rng.random_range(20000..=60000u16);
        if !children.contains_key(&port) && TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    bail!("failed to find a free port for health check")
}

/// Check TCP connectivity to host:port with the given timeout.
pub fn check_tcp(host: &str, port: u16, timeout: Duration) -> Result<()> {
    debug!(
        "TCP check {}:{} (timeout {:?})",
        host.escape_debug(),
        port,
        timeout
    );
    let addr_str = format!("{host}:{port}");
    let addr: SocketAddr = addr_str
        .to_socket_addrs()
        .with_context(|| format!("failed to resolve {addr_str}"))?
        .next()
        .with_context(|| format!("no addresses found for {addr_str}"))?;

    TcpStream::connect_timeout(&addr, timeout)
        .with_context(|| format!("TCP connect to {addr} timed out or failed"))?;

    debug!("TCP check {}:{} succeeded", host.escape_debug(), port);
    Ok(())
}

/// Generate a minimal xray config for tunnel checking.
/// Returns a `NamedTempFile` that auto-deletes on drop, preventing credential
/// leakage if the process is killed before the `TunnelGuard` is constructed.
pub fn generate_temp_config(
    params: &ProxyParams,
    local_port: u16,
    diagnostics: bool,
) -> Result<NamedTempFile> {
    let stream_settings = crate::protocol::build_stream_settings(params);
    let outbound_settings = crate::protocol::build_outbound_settings(params);

    let config = serde_json::json!({
        "log": { "loglevel": if diagnostics { "debug" } else { "none" } },
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": local_port,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": false },
        }],
        "outbounds": [{
            "protocol": params.protocol,
            "tag": "proxy",
            "settings": outbound_settings,
            "streamSettings": stream_settings,
        }],
    });

    write_probe(&config)
}

/// Probe the selected outbound even when a panel's domain rule would send
/// the check directly. Keep the rest of the graph for chained dialers, DNS
/// and other dependencies. Only this temporary document gets the override.
pub fn generate_profile_probe(
    live: &serde_json::Value,
    slot: usize,
    local_port: u16,
    diagnostics: bool,
) -> Result<NamedTempFile> {
    let outbounds = live["outbounds"]
        .as_array()
        .context("missing profile outbounds")?;
    anyhow::ensure!(
        crate::jsonsubs::is_candidate(outbounds, slot),
        "invalid probe candidate"
    );
    let selected = &outbounds[slot];
    let outbound = selected["tag"]
        .as_str()
        .filter(|tag| !tag.trim().is_empty())
        .context("missing selected proxy tag")?;
    let mut probe = live.clone();
    let socks = probe
        .pointer_mut("/inbounds/0")
        .context("missing local SOCKS inbound")?;
    anyhow::ensure!(socks["protocol"] == "socks", "invalid local SOCKS inbound");
    socks["port"] = local_port.into();
    if socks.get("tag").is_none() || socks["tag"] == "" {
        socks["tag"] = "corvex-probe".into();
    }
    let inbound = socks["tag"]
        .as_str()
        .filter(|tag| !tag.trim().is_empty())
        .context("invalid local SOCKS tag")?;
    let route = serde_json::json!({
        "type":"field", "network":"tcp", "inboundTag":[inbound], "outboundTag":outbound
    });
    probe
        .pointer_mut("/routing/rules")
        .and_then(|v| v.as_array_mut())
        .context("missing profile routing rules")?
        .insert(0, route);
    for service in ["api", "metrics"] {
        if let Some(listen) = probe.pointer_mut(&format!("/{service}/listen")) {
            if listen.as_str().is_some_and(|value| !value.is_empty()) {
                *listen = "127.0.0.1:0".into();
            }
        }
    }
    let log = probe
        .get_mut("log")
        .and_then(|l| l.as_object_mut())
        .context("missing profile log settings")?;
    log.remove("access");
    log.remove("error");
    log.insert(
        "loglevel".into(),
        if diagnostics { "debug" } else { "none" }.into(),
    );
    write_probe(&probe)
}

fn write_probe(config: &serde_json::Value) -> Result<NamedTempFile> {
    let json = serde_json::to_string_pretty(config).context("failed to serialize temp config")?;

    let mut file = NamedTempFile::with_suffix(".json").context("failed to create temp config")?;
    std::io::Write::write_all(&mut file, json.as_bytes()).context("failed to write temp config")?;

    Ok(file)
}

/// Spawn and registration share the cancellation lock. No child can appear
/// untracked after a winner cancels the sweep. Never hold it during network IO.
#[derive(Default)]
struct Probes {
    cancelled: bool,
    children: HashMap<u16, Child>,
}

impl Probes {
    fn cancel(&mut self) {
        self.cancelled = true;
        for child in self.children.values_mut() {
            // Closing the losing SOCKS connections interrupts blocking HTTP.
            // Each worker still owns its guard and will wait for its own child.
            let _ = child.kill();
        }
    }
}

struct TunnelGuard<'a> {
    probes: &'a Mutex<Probes>,
    port: u16,
    _config_file: NamedTempFile,
}

impl TunnelGuard<'_> {
    fn try_wait(&self) -> std::io::Result<Option<ExitStatus>> {
        self.probes
            .lock()
            .unwrap()
            .children
            .get_mut(&self.port)
            .expect("guard owns a registered child")
            .try_wait()
    }
}

impl Drop for TunnelGuard<'_> {
    fn drop(&mut self) {
        let child = self.probes.lock().unwrap().children.remove(&self.port);
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

// Pass the hostname to Xray so the probe does not depend on local DNS for its destination.
fn tunnel_agent_config(local_port: u16) -> Result<ureq::config::Config> {
    let proxy = ureq::Proxy::new(&format!("socks5h://127.0.0.1:{local_port}"))
        .context("failed to create SOCKS proxy")?;
    Ok(ureq::Agent::config_builder()
        .proxy(Some(proxy))
        .timeout_global(Some(Duration::from_secs(10)))
        .build())
}

/// Check tunnel connectivity by spawning a temp xray and making an HTTP request through it.
/// Returns the round-trip latency.
pub fn check_tunnel(params: &ProxyParams, xray_bin: &str) -> Result<Duration> {
    probe_tunnel(
        &Mutex::new(Probes::default()),
        xray_bin,
        |port, diagnostics| {
            debug!(
                "tunnel check: starting xray, protocol={}, network={}, security={}, SOCKS5=127.0.0.1:{port}",
                params.protocol.escape_debug(),
                params.network.escape_debug(),
                params.security.escape_debug()
            );
            generate_temp_config(params, port, diagnostics)
        },
    )
}

fn probe_tunnel(
    probes: &Mutex<Probes>,
    xray_bin: &str,
    build_file: impl FnOnce(u16, bool) -> Result<NamedTempFile>,
) -> Result<Duration> {
    let diagnostics = log::log_enabled!(log::Level::Debug);
    let mut registry = probes.lock().unwrap();
    anyhow::ensure!(!registry.cancelled, "profile sweep cancelled");
    // Reserve the selected port from other concurrent probes even before
    // this Xray has finished binding its socket.
    let local_port = find_free_port(&registry.children)?;
    let config_file = build_file(local_port, diagnostics)?;
    // Send raw Xray output directly to the terminal, bypassing corvex.log.
    let output = if diagnostics {
        Stdio::inherit
    } else {
        Stdio::null
    };
    let child = crate::xray::run_command(xray_bin, config_file.path())
        .stdout(output())
        .stderr(output())
        .spawn()
        .context("failed to spawn xray for tunnel check")?;

    let pid = child.id();
    registry.children.insert(local_port, child);
    drop(registry);
    let guard = TunnelGuard {
        probes,
        port: local_port,
        _config_file: config_file,
    };

    let startup = Instant::now();
    crate::xray::wait_for_listener(local_port, || guard.try_wait())?;

    debug!(
        "tunnel check: xray pid={} listening after {:?}, GET {CHECK_URL} via SOCKS5h (remote DNS, timeout 10s)",
        pid,
        startup.elapsed()
    );
    let agent = ureq::Agent::new_with_config(tunnel_agent_config(local_port)?);

    let start = Instant::now();
    let response = agent.get(CHECK_URL).call().map_err(|error| {
        let reason = crate::subscription::describe_fetch_error(&error);
        debug!(
            "tunnel check: GET failed after {:?}, xray: {}",
            start.elapsed(),
            match guard.try_wait() {
                Ok(None) => "still running".to_string(),
                Ok(Some(status)) => format!("exited with {status}"),
                Err(error) => format!("status unavailable ({:?})", error.kind()),
            }
        );
        anyhow::anyhow!("GET {CHECK_URL} via SOCKS5 failed: {reason}")
    })?;
    let latency = start.elapsed();
    debug!(
        "tunnel check: HTTP {} after {:?}",
        response.status().as_u16(),
        latency
    );

    drop(guard);

    Ok(latency)
}

const TCP_TIMEOUT: Duration = Duration::from_secs(5);
const DEGRADED_THRESHOLD: Duration = Duration::from_millis(3000);

/// One line per candidate in the health-check sweep: which candidate it is,
/// where it points, and what happened to it.
///
/// This used to be a bare `eprintln!`, so the only visible sign of a long sweep
/// never reached `corvex.log` — the file that gets read when a start took two
/// minutes and nobody was watching the terminal. `outcome` is "testing" before
/// the checks run and the verdict afterwards, so a sweep that hangs still shows
/// which candidate it hung on.
///
/// The host is rendered with [`str::escape_debug`], because it is not corvex's
/// string: it arrives verbatim from the subscription, either as the authority
/// of a URI or as `outbounds[0].settings.vnext[0].address` of a JSON entry,
/// and nothing between there and here requires it to look like a hostname.
/// This line is emitted at `info`, which is the default level, so a panel that
/// answers with an address containing a newline writes a second line into
/// `corvex.log` that reads exactly like one of corvex's own — and one
/// containing `\x1b[` rewrites the terminal the sweep is printing to.
/// `escape_debug` is the right shape for it rather than a strip: it is
/// injective, so two different addresses never render alike, and it escapes
/// the whole of the Unicode `C*` and `Z*` classes, which takes in the bidi
/// overrides that reorder a line without carrying a control character at all.
/// A hostname that is actually a hostname passes through it untouched.
fn candidate_line(index: usize, total: usize, host: &str, port: u16, outcome: &str) -> String {
    format!(
        "candidate {}/{total} {}:{port}: {outcome}",
        index + 1,
        host.escape_debug()
    )
}

const PROFILE_STAGGER: Duration = Duration::from_millis(150);
const PROFILE_LIMIT: usize = 3;

struct ProfileQueue<T> {
    next: usize,
    due: Instant,
    winner: Option<T>,
}

/// Start candidates in subscription order. Failure frees a slot immediately;
/// otherwise the next worker waits for the current candidate's head start.
fn race_profiles<T: Send>(
    entries: &[crate::jsonsubs::ServerEntry],
    stagger: Duration,
    probe: impl Fn(usize, &Mutex<Probes>) -> Result<(Duration, T)> + Sync,
) -> Result<T> {
    let count = entries.len();
    let probes = Mutex::new(Probes::default());
    let queue = Mutex::new(ProfileQueue {
        next: 0,
        due: Instant::now(),
        winner: None,
    });
    let wake = Condvar::new();
    std::thread::scope(|scope| {
        for _ in 0..count.min(PROFILE_LIMIT) {
            scope.spawn(|| loop {
                let mut state = queue.lock().unwrap();
                loop {
                    if state.next == count || state.winner.is_some() {
                        return;
                    }
                    let delay = state.due.saturating_duration_since(Instant::now());
                    if delay.is_zero() {
                        break;
                    }
                    state = wake.wait_timeout(state, delay).unwrap().0;
                }
                let index = state.next;
                state.next += 1;
                state.due = Instant::now() + stagger;
                drop(state);

                let line = |result: &str| match entries[index].endpoint() {
                    Some((host, port)) => candidate_line(index, count, host, port, result),
                    None => format!("candidate {}/{count} (Xray profile): {result}", index + 1),
                };
                info!("{}", line("testing"));
                let result = probe(index, &probes);
                let mut state = queue.lock().unwrap();
                if state.winner.is_some() {
                    // Losing probes normally see EOF as their child is killed.
                    // Do not report those cancellations as connection failures.
                    return;
                }
                if let Some(winner) = accept_candidate(result, line) {
                    state.winner = Some(winner);
                    probes.lock().unwrap().cancel();
                    wake.notify_all();
                    return;
                }
                state.due = Instant::now();
                wake.notify_one();
            });
        }
    });
    queue
        .into_inner()
        .unwrap()
        .winner
        .context("no reachable servers found")
}

/// Probe the exact overlaid document that will be installed. An endpoint
/// is only a display hint: a profile may use a selector or a chained dialer.
pub fn find_alive_profile(
    entries: &[crate::jsonsubs::ServerEntry],
    xray_bin: &str,
    build: impl Fn(&crate::jsonsubs::ServerEntry) -> Result<serde_json::Value> + Sync,
) -> Result<serde_json::Value> {
    race_profiles(entries, PROFILE_STAGGER, |i, probes| {
        let config = build(&entries[i])?;
        let latency = probe_tunnel(probes, xray_bin, |port, diagnostics| {
            debug!(
                "tunnel check: starting xray with subscription profile, SOCKS5=127.0.0.1:{port}"
            );
            generate_profile_probe(&config, entries[i].slot, port, diagnostics)
        })?;
        Ok((latency, config))
    })
}

/// The URI path can reject dead TCP destinations before starting Xray.
pub fn find_alive_params(candidates: &[ProxyParams], xray_bin: &str) -> Result<usize> {
    for (i, p) in candidates.iter().enumerate() {
        let line = |outcome: &str| candidate_line(i, candidates.len(), &p.host, p.port, outcome);
        info!("{}", line("testing"));
        if let Err(error) = check_tcp(&p.host, p.port, TCP_TIMEOUT) {
            debug!("TCP check failed: {}", format!("{error:#}").escape_debug());
            info!("{}", line("TCP check failed, skipping"));
            continue;
        }
        if let Some(index) =
            accept_candidate(check_tunnel(p, xray_bin).map(|latency| (latency, i)), line)
        {
            return Ok(index);
        }
    }
    bail!("no reachable servers found")
}

fn accept_candidate<T>(result: Result<(Duration, T)>, line: impl Fn(&str) -> String) -> Option<T> {
    match result {
        Ok((latency, result)) if latency <= DEGRADED_THRESHOLD => {
            info!("{}", line(&format!("alive ({latency:?})")));
            return Some(result);
        }
        Ok((latency, _)) => info!("{}", line(&format!("too slow ({latency:?})"))),
        Err(error) => info!(
            "{}",
            line(&format!(
                "tunnel check failed: {}",
                error.to_string().escape_debug()
            ))
        ),
    }
    None
}

/// Find the first alive server from a list of VLESS URIs.
/// Parses each URI to `ProxyParams`, skipping unparseable ones, then delegates
/// selection to `find_alive_params`.
pub fn find_alive_server(uris: &[String], xray_bin: &str) -> Result<String> {
    let parsed: Vec<(&String, ProxyParams)> = uris
        .iter()
        .enumerate()
        .filter_map(|(i, uri)| match crate::protocol::parse_uri(uri) {
            Ok(params) => Some((uri, params)),
            Err(_) => {
                log::warn!(
                    "subscription URI parser: [{}/{}] skipping unparseable URI",
                    i + 1,
                    uris.len()
                );
                None
            }
        })
        .collect();

    let candidates: Vec<ProxyParams> = parsed.iter().map(|(_, p)| p.clone()).collect();
    let idx = find_alive_params(&candidates, xray_bin)?;
    Ok(parsed[idx].0.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn candidates(count: usize) -> Vec<crate::jsonsubs::ServerEntry> {
        (0..count)
            .map(|_| crate::jsonsubs::ServerEntry {
                profile: std::sync::Arc::new(serde_json::json!({"outbounds":[{}]})),
                slot: 0,
            })
            .collect()
    }

    #[test]
    fn fast_primary_stops_scheduling_and_failure_immediately_replaces_a_candidate() {
        let calls = Mutex::new(Vec::new());
        let started = Instant::now();
        let winner = race_profiles(&candidates(8), Duration::from_secs(10), |index, _| {
            calls.lock().unwrap().push(index);
            match index {
                0 => bail!("dead"),
                1 => Ok((DEGRADED_THRESHOLD + Duration::from_millis(1), index)),
                _ => Ok((DEGRADED_THRESHOLD, index)),
            }
        })
        .unwrap();
        assert_eq!(winner, 2);
        assert_eq!(calls.into_inner().unwrap(), [0, 1, 2]);
        assert!(started.elapsed() < Duration::from_secs(2));

        let first = race_profiles(&candidates(6), PROFILE_STAGGER, |index, _| {
            assert_eq!(index, 0);
            Ok((Duration::ZERO, "first"))
        })
        .unwrap();
        assert_eq!(first, "first");
    }

    #[test]
    fn failed_sweep_is_bounded_and_exhausts_each_profile_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let running = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let tested = Mutex::new(Vec::new());
        let result = race_profiles::<()>(&candidates(12), Duration::ZERO, |index, _| {
            let count = running.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(count, Ordering::SeqCst);
            tested.lock().unwrap().push(index);
            std::thread::sleep(Duration::from_millis(20));
            running.fetch_sub(1, Ordering::SeqCst);
            bail!("unavailable")
        });
        assert!(result.is_err());
        assert_eq!(peak.load(Ordering::SeqCst), 3);
        assert_eq!(running.load(Ordering::SeqCst), 0);
        let mut tested = tested.into_inner().unwrap();
        tested.sort_unstable();
        assert_eq!(tested, (0..12).collect::<Vec<_>>());
        assert!(race_profiles::<()>(&[], Duration::ZERO, |_, _| unreachable!()).is_err());
    }

    #[test]
    fn cancelled_sweep_rejects_late_probe_registration() {
        let probes = Mutex::new(Probes::default());
        probes.lock().unwrap().cancel();
        let result = probe_tunnel(&probes, "unused", |_, _| panic!("probe should not start"));
        assert!(result.unwrap_err().to_string().contains("cancelled"));
        assert!(probes.lock().unwrap().children.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn winner_interrupts_blocked_local_read_and_reaps_the_loser() {
        use std::io::Read;
        use std::os::fd::OwnedFd;
        use std::sync::OnceLock;
        // Hold one end of a TCP connection open in a fake child. A client
        // blocked on a response must wake through socket closure on cancellation.
        let spawned = OnceLock::new();
        let started = Instant::now();
        let result = race_profiles(&candidates(2), PROFILE_STAGGER, |index, probes| {
            if index == 1 {
                let deadline = Instant::now() + Duration::from_secs(1);
                while spawned.get().is_none() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
                return Ok((Duration::from_millis(5), "second"));
            }
            let listener = TcpListener::bind(("127.0.0.1", 0))?;
            let port = listener.local_addr()?.port();
            let mut reader = TcpStream::connect(listener.local_addr()?)?;
            reader.set_read_timeout(Some(Duration::from_secs(10)))?;
            let (peer, _) = listener.accept()?;
            let file = NamedTempFile::new()?;
            let mut active = probes.lock().unwrap();
            anyhow::ensure!(!active.cancelled, "late registration");
            let child = std::process::Command::new("/bin/sleep")
                .arg("10")
                .stdin(Stdio::from(OwnedFd::from(peer)))
                .spawn()?;
            let pid = child.id();
            active.children.insert(port, child);
            drop(active);
            let _guard = TunnelGuard {
                probes,
                port,
                _config_file: file,
            };
            spawned
                .set((pid, _guard._config_file.path().to_path_buf()))
                .unwrap();
            let mut byte = [0];
            reader.read_exact(&mut byte)?;
            bail!("unexpected data")
        })
        .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(result, "second");
        assert!(
            elapsed >= PROFILE_STAGGER && elapsed < Duration::from_secs(2),
            "selection took {elapsed:?}"
        );
        let (pid, path) = spawned.into_inner().unwrap();
        assert!(!path.exists());
        assert_eq!(
            nix::sys::wait::waitpid(
                nix::unistd::Pid::from_raw(pid as i32),
                Some(nix::sys::wait::WaitPidFlag::WNOHANG)
            ),
            Err(nix::errno::Errno::ECHILD),
        );
    }

    #[test]
    fn profile_probe_does_not_rebind_live_control_ports() {
        use serde_json::{json, Value};
        let live = json!({
            "inbounds":[{"protocol":"socks","port":12345}],
            "outbounds":[{"tag":"proxy","protocol":"vless"}],
            "routing":{"rules":[]},
            "log":{},
            "api":{"listen":"127.0.0.1:10011","tag":"api","services":["StatsService"]},
            "metrics":{"listen":"[::1]:10012","tag":"metrics","extra":true}
        });
        let file = generate_profile_probe(&live, 0, 32000, false).unwrap();
        let probe: Value = serde_json::from_slice(&fs::read(file.path()).unwrap()).unwrap();
        for service in ["api", "metrics"] {
            let mut expected = live[service].clone();
            assert_ne!(expected["listen"], "127.0.0.1:0");
            expected["listen"] = json!("127.0.0.1:0");
            assert_eq!(probe[service], expected);
        }
    }

    #[test]
    fn tunnel_probe_delegates_dns_to_xray() {
        let config = tunnel_agent_config(31234).unwrap();
        let proxy = config.proxy().unwrap();
        assert_eq!(proxy.host(), "127.0.0.1");
        assert_eq!(proxy.port(), 31234);
        assert!(
            !proxy.resolve_target(),
            "the SOCKS request must carry the hostname"
        );
        assert_eq!(config.timeouts().global, Some(Duration::from_secs(10)));
    }

    /// The sweep line is the only progress a long candidate search shows. It
    /// carries a 1-based index (users count candidates from one), the endpoint,
    /// and the outcome, and the same format is reused for the verdict so the
    /// two lines pair up in the log.
    #[test]
    fn test_candidate_line_numbers_from_one() {
        assert_eq!(
            candidate_line(0, 3, "example.com", 443, "testing"),
            "candidate 1/3 example.com:443: testing"
        );
        assert_eq!(
            candidate_line(2, 3, "example.com", 8443, "TCP check failed, skipping"),
            "candidate 3/3 example.com:8443: TCP check failed, skipping"
        );
    }

    /// The address in that line comes from the subscription and is never
    /// checked against anything that looks like a hostname, so a panel can put
    /// a newline or an escape sequence in it. The line is emitted at the
    /// default level and goes to `corvex.log` as well as the terminal, which
    /// makes it forgery: the second half of the address below would otherwise
    /// arrive in the file as a record of its own, in corvex's own format,
    /// reporting a start that never happened.
    #[test]
    fn candidate_line_escapes_an_address_the_panel_chose() {
        let forged = "evil.example\n2026-08-25T09:00:00Z [INFO] start complete (0ms)";
        let line = candidate_line(0, 1, forged, 443, "testing");

        assert!(
            !line.contains('\n'),
            "a newline in the address must not split the record: {line}"
        );
        assert!(
            line.contains("evil.example") && line.contains("start complete"),
            "the bytes are escaped, not dropped, so the log still shows what was sent: {line}"
        );

        let ansi = candidate_line(0, 1, "evil.example\u{1b}[2J", 443, "testing");
        assert!(
            !ansi.contains('\u{1b}'),
            "an escape sequence must not reach the terminal: {ansi}"
        );
    }

    #[test]
    fn test_valid_address_format_parsing() {
        let addr_str = "127.0.0.1:80";
        let addrs: Vec<SocketAddr> = addr_str.to_socket_addrs().unwrap().collect();
        assert!(!addrs.is_empty());
        assert_eq!(addrs[0].port(), 80);
        assert_eq!(addrs[0].ip().to_string(), "127.0.0.1");
    }

    fn sample_params() -> ProxyParams {
        crate::protocol::parse_uri(
            "vless://test-uuid-1234@server.example.com:443?encryption=none&type=grpc&mode=multi&security=tls&sni=server.example.com&fp=chrome&alpn=h2#TestServer"
        ).unwrap()
    }

    #[test]
    fn test_generate_temp_config_valid_json() {
        let params = sample_params();
        let port = 30000;
        let file = generate_temp_config(&params, port, false).unwrap();

        let content = fs::read_to_string(file.path()).unwrap();
        let config: serde_json::Value = serde_json::from_str(&content).unwrap();

        assert_eq!(config["log"]["loglevel"], "none");
        assert!(config["inbounds"].is_array());
        assert!(config["outbounds"].is_array());
    }

    #[test]
    fn test_generate_temp_config_correct_port() {
        let params = sample_params();
        let port = 31234;
        let file = generate_temp_config(&params, port, false).unwrap();

        let content = fs::read_to_string(file.path()).unwrap();
        let config: serde_json::Value = serde_json::from_str(&content).unwrap();

        assert_eq!(config["inbounds"][0]["port"], port);
        assert_eq!(config["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(config["inbounds"][0]["protocol"], "socks");
    }

    #[test]
    fn test_generate_temp_config_correct_address() {
        let params = sample_params();
        let port = 31235;
        let file = generate_temp_config(&params, port, false).unwrap();

        let content = fs::read_to_string(file.path()).unwrap();
        let config: serde_json::Value = serde_json::from_str(&content).unwrap();

        let vnext = &config["outbounds"][0]["settings"]["vnext"][0];
        assert_eq!(vnext["address"], "server.example.com");
        assert_eq!(vnext["port"], 443);
        assert_eq!(vnext["users"][0]["id"], "test-uuid-1234");
        assert_eq!(vnext["users"][0]["encryption"], "none");
    }

    #[test]
    fn test_generate_temp_config_stream_settings() {
        let params = sample_params();
        let port = 31236;
        let file = generate_temp_config(&params, port, false).unwrap();

        let content = fs::read_to_string(file.path()).unwrap();
        let config: serde_json::Value = serde_json::from_str(&content).unwrap();

        let stream = &config["outbounds"][0]["streamSettings"];
        assert_eq!(stream["network"], "grpc");
        assert_eq!(stream["security"], "tls");
        assert_eq!(stream["tlsSettings"]["serverName"], "server.example.com");
        assert_eq!(stream["tlsSettings"]["fingerprint"], "chrome");
        assert_eq!(stream["grpcSettings"]["multiMode"], true);
    }

    #[test]
    fn test_generate_temp_config_auto_cleanup() {
        let params = sample_params();
        let port = 31237;
        let file = generate_temp_config(&params, port, false).unwrap();
        let path = file.path().to_path_buf();
        assert!(path.exists());
        drop(file);
        assert!(!path.exists(), "temp config should be deleted on drop");
    }

    #[test]
    fn test_find_alive_server_all_unreachable() {
        // URIs pointing to non-routable addresses — TCP check fails quickly
        let uris = vec![
            "vless://uuid@192.0.2.1:443?type=grpc&security=tls#Server1".to_string(),
            "vless://uuid@192.0.2.2:443?type=grpc&security=tls#Server2".to_string(),
        ];
        let result = find_alive_server(&uris, "xray");
        assert!(result.is_err());
        assert!(
            result.unwrap_err().to_string().contains("no reachable"),
            "expected 'no reachable servers' error"
        );
    }

    #[test]
    fn test_find_alive_server_invalid_uris_skipped() {
        let uris = vec![
            "not-a-valid-uri".to_string(),
            "vmess://something".to_string(),
        ];
        let result = find_alive_server(&uris, "xray");
        assert!(result.is_err());
    }

    #[test]
    fn test_find_alive_server_empty_list() {
        let result = find_alive_server(&[], "xray");
        assert!(result.is_err());
    }

    #[test]
    fn test_find_alive_params_empty_list() {
        let result = find_alive_params(&[], "xray");
        assert!(result.is_err());
        assert!(
            result.unwrap_err().to_string().contains("no reachable"),
            "expected 'no reachable servers' error"
        );
    }

    #[test]
    fn test_generate_temp_config_minimal_params() {
        let params = crate::protocol::parse_uri("vless://uuid@host.net:8443").unwrap();
        let port = 31238;
        let file = generate_temp_config(&params, port, false).unwrap();

        let content = fs::read_to_string(file.path()).unwrap();
        let config: serde_json::Value = serde_json::from_str(&content).unwrap();

        // No tlsSettings or grpcSettings
        assert!(config["outbounds"][0]["streamSettings"]["tlsSettings"].is_null());
        assert!(config["outbounds"][0]["streamSettings"]["grpcSettings"].is_null());
    }
}
