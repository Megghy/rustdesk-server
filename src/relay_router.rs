use crate::common::{get_arg, get_arg_opt};
use hbb_common::{
    config,
    futures::{future::join_all, stream::FuturesUnordered, StreamExt},
    log,
    tokio::{
        self,
        net::{lookup_host, TcpStream},
        sync::Notify,
        time::{sleep, timeout, Duration},
    },
};
use maxminddb::geoip2;
use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, RwLock,
    },
    time::Instant,
};

const DEFAULT_CHECK_INTERVAL_SECS: u64 = 5;
const DEFAULT_CHECK_TIMEOUT_MS: u64 = 3_000;
const DEFAULT_FAIL_THRESHOLD: u32 = 2;
const DEFAULT_RECOVER_THRESHOLD: u32 = 1;
const MIN_CHECK_INTERVAL_SECS: u64 = 1;
const MIN_CHECK_TIMEOUT_MS: u64 = 200;
const GEO_TIE_TOLERANCE_KM: f64 = 50.0;
const EARTH_RADIUS_KM: f64 = 6_371.0;

const DEFAULT_GEOIP_CANDIDATES: &[&str] = &[
    "GeoLite2-City.mmdb",
    "geoip-city.mmdb",
    "/data/GeoLite2-City.mmdb",
    "/root/GeoLite2-City.mmdb",
];

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GeoCoord {
    pub lat: f64,
    pub lon: f64,
}

impl GeoCoord {
    pub fn new(lat: f64, lon: f64) -> Option<Self> {
        if lat.is_finite()
            && lon.is_finite()
            && (-90.0..=90.0).contains(&lat)
            && (-180.0..=180.0).contains(&lon)
        {
            Some(Self { lat, lon })
        } else {
            None
        }
    }
}

#[derive(Clone, Debug)]
pub struct HealthCheckConfig {
    pub interval: Duration,
    pub timeout: Duration,
    pub fail_threshold: u32,
    pub recover_threshold: u32,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(DEFAULT_CHECK_INTERVAL_SECS),
            timeout: Duration::from_millis(DEFAULT_CHECK_TIMEOUT_MS),
            fail_threshold: DEFAULT_FAIL_THRESHOLD,
            recover_threshold: DEFAULT_RECOVER_THRESHOLD,
        }
    }
}

impl HealthCheckConfig {
    pub fn from_env() -> Self {
        let interval_secs = parse_u64_arg("RELAY_CHECK_INTERVAL_SECS", DEFAULT_CHECK_INTERVAL_SECS)
            .max(MIN_CHECK_INTERVAL_SECS);
        let timeout_ms = parse_u64_arg("RELAY_CHECK_TIMEOUT_MS", DEFAULT_CHECK_TIMEOUT_MS)
            .max(MIN_CHECK_TIMEOUT_MS);
        let fail_threshold =
            parse_u32_arg("RELAY_FAIL_THRESHOLD", DEFAULT_FAIL_THRESHOLD).max(1);
        let recover_threshold =
            parse_u32_arg("RELAY_RECOVER_THRESHOLD", DEFAULT_RECOVER_THRESHOLD).max(1);
        Self {
            interval: Duration::from_secs(interval_secs),
            timeout: Duration::from_millis(timeout_ms),
            fail_threshold,
            recover_threshold,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RelayNode {
    pub addr: String,
    pub host: String,
    pub probe_addr: String,
    pub tier: u32,
    pub explicit_coord: Option<GeoCoord>,
    pub resolved_ip: Option<IpAddr>,
    pub coord: Option<GeoCoord>,
    pub healthy: bool,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
    pub last_rtt_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectionDecision {
    pub relay: String,
    pub reason: String,
}

struct GeoIpState {
    reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    db_path: Option<PathBuf>,
    overrides: HashMap<String, GeoCoord>,
}

impl GeoIpState {
    fn load(explicit_path: Option<&str>, override_spec: &str) -> Self {
        let overrides = parse_geoip_overrides(override_spec);
        let (reader, db_path) = load_geoip_reader(explicit_path);
        Self {
            reader,
            db_path,
            overrides,
        }
    }

    fn lookup_ip(&self, ip: IpAddr) -> Option<GeoCoord> {
        let ip = normalize_ip(ip);
        if let Some(coord) = self.overrides.get(&ip.to_string()) {
            return Some(*coord);
        }
        let reader = self.reader.as_ref()?;
        let city: geoip2::City = reader.lookup(ip).ok()?;
        let loc = city.location?;
        GeoCoord::new(loc.latitude?, loc.longitude?)
    }

    fn resolve_relay_coord(
        &self,
        host: &str,
        resolved_ip: Option<IpAddr>,
        explicit_coord: Option<GeoCoord>,
    ) -> Option<GeoCoord> {
        if explicit_coord.is_some() {
            return explicit_coord;
        }
        if let Some(coord) = self.overrides.get(host) {
            return Some(*coord);
        }
        let ip = resolved_ip?;
        self.lookup_ip(ip)
    }
}

struct RouterInner {
    relays: Vec<RelayNode>,
    geo: GeoIpState,
    geo_path_arg: Option<String>,
    geo_override_arg: String,
    health_cfg: HealthCheckConfig,
    all_unhealthy_logged: bool,
}

#[derive(Clone)]
pub struct RelayRouter {
    inner: Arc<RwLock<RouterInner>>,
    rotation: Arc<AtomicUsize>,
    probe_notify: Arc<Notify>,
}

#[derive(Clone, Debug)]
struct ProbeOutcome {
    addr: String,
    ok: bool,
    rtt_ms: Option<u64>,
    resolved_ip: Option<IpAddr>,
}

impl RelayRouter {
    pub fn from_env(relay_spec: &str) -> Self {
        let geo_path_arg = get_arg_opt("geoip-db").filter(|s| !s.trim().is_empty());
        let geo_override_arg = get_arg("geoip-override");
        let health_cfg = HealthCheckConfig::from_env();
        Self::new(relay_spec, geo_path_arg, geo_override_arg, health_cfg)
    }

    pub fn new(
        relay_spec: &str,
        geo_path_arg: Option<String>,
        geo_override_arg: String,
        health_cfg: HealthCheckConfig,
    ) -> Self {
        let geo = GeoIpState::load(geo_path_arg.as_deref(), &geo_override_arg);
        let relays = parse_relay_specs(relay_spec, &geo);
        log::info!(
            "relay-router initialized: relays={}, geoip={}, check_interval={}s, fail_threshold={}",
            relays.len(),
            geo.db_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".to_owned()),
            health_cfg.interval.as_secs(),
            health_cfg.fail_threshold,
        );
        for r in &relays {
            log::info!(
                "relay node: addr={} tier={} ip={:?} coord={:?}",
                r.addr,
                r.tier,
                r.resolved_ip,
                r.coord
            );
        }
        Self {
            inner: Arc::new(RwLock::new(RouterInner {
                relays,
                geo,
                geo_path_arg,
                geo_override_arg,
                health_cfg,
                all_unhealthy_logged: false,
            })),
            rotation: Arc::new(AtomicUsize::new(0)),
            probe_notify: Arc::new(Notify::new()),
        }
    }

    pub fn update_relays(&self, relay_spec: &str) {
        {
            let mut inner = self.write_inner();
            let prev: HashMap<String, RelayNode> = inner
                .relays
                .iter()
                .map(|r| (r.addr.clone(), r.clone()))
                .collect();
            let mut updated = parse_relay_specs(relay_spec, &inner.geo);
            for r in &mut updated {
                if let Some(old) = prev.get(&r.addr) {
                    r.healthy = old.healthy;
                    r.consecutive_failures = old.consecutive_failures;
                    r.consecutive_successes = old.consecutive_successes;
                    r.last_rtt_ms = old.last_rtt_ms;
                    if r.resolved_ip.is_none() {
                        r.resolved_ip = old.resolved_ip;
                    }
                    r.coord =
                        inner
                            .geo
                            .resolve_relay_coord(&r.host, r.resolved_ip, r.explicit_coord);
                }
            }
            inner.relays = updated;
            inner.all_unhealthy_logged = false;
            log::info!(
                "relay-servers updated: {:?}",
                inner
                    .relays
                    .iter()
                    .map(|r| format!("{}@tier={}", r.addr, r.tier))
                    .collect::<Vec<_>>()
            );
        }
        self.probe_notify.notify_one();
    }

    pub async fn reload_geo(&self) -> String {
        let (geo_path_arg, geo_override_arg) = {
            let inner = self.read_inner();
            (inner.geo_path_arg.clone(), inner.geo_override_arg.clone())
        };
        let geo = match tokio::task::spawn_blocking(move || {
            GeoIpState::load(geo_path_arg.as_deref(), &geo_override_arg)
        })
        .await
        {
            Ok(geo) => geo,
            Err(err) => {
                log::error!("reload-geo task failed: {err}");
                return format!("reload-geo failed: {err}\n");
            }
        };

        let (summary, needs_probe) = {
            let mut inner = self.write_inner();
            let mut needs_probe = false;
            for r in &mut inner.relays {
                if r.resolved_ip.is_none() {
                    r.resolved_ip = parse_literal_ip(&r.host);
                    if r.resolved_ip.is_none() {
                        needs_probe = true;
                    }
                }
                r.coord = geo.resolve_relay_coord(&r.host, r.resolved_ip, r.explicit_coord);
            }
            let db_desc = geo
                .db_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".to_owned());
            let relays_with_geo = inner.relays.iter().filter(|r| r.coord.is_some()).count();
            let total = inner.relays.len();
            inner.geo = geo;
            (
                format!("geoip={db_desc} relays_with_geo={relays_with_geo}/{total}\n"),
                needs_probe,
            )
        };
        if needs_probe {
            self.probe_notify.notify_one();
        }
        log::info!("reload-geo: {}", summary.trim());
        summary
    }

    pub fn healthy_addrs(&self) -> Vec<String> {
        let inner = self.read_inner();
        let healthy: Vec<String> = inner
            .relays
            .iter()
            .filter(|r| r.healthy)
            .map(|r| r.addr.clone())
            .collect();
        if healthy.is_empty() {
            inner.relays.iter().map(|r| r.addr.clone()).collect()
        } else {
            healthy
        }
    }

    pub fn status_report(&self) -> String {
        let inner = self.read_inner();
        let mut out = String::new();
        let db_desc = inner
            .geo
            .db_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".to_owned());
        let _ = writeln!(
            out,
            "geoip={} interval={}s timeout={}ms fail_threshold={} recover_threshold={}",
            db_desc,
            inner.health_cfg.interval.as_secs(),
            inner.health_cfg.timeout.as_millis(),
            inner.health_cfg.fail_threshold,
            inner.health_cfg.recover_threshold,
        );
        for r in &inner.relays {
            let state = if r.healthy { "UP" } else { "DOWN" };
            let rtt = r
                .last_rtt_ms
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "-".to_owned());
            let coord = r
                .coord
                .map(|c| format!("{:.2},{:.2}", c.lat, c.lon))
                .unwrap_or_else(|| "-".to_owned());
            let ip = r
                .resolved_ip
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "-".to_owned());
            let _ = writeln!(
                out,
                "{} state={} tier={} rtt={} fails={} ip={} geo={}",
                r.addr, state, r.tier, rtt, r.consecutive_failures, ip, coord
            );
        }
        out
    }

    pub fn select_relay(&self, pa: IpAddr, pb: IpAddr) -> String {
        self.select_relay_with_reason(pa, pb).relay
    }

    pub fn select_relay_with_reason(&self, pa: IpAddr, pb: IpAddr) -> SelectionDecision {
        let inner = self.read_inner();
        if inner.relays.is_empty() {
            return SelectionDecision {
                relay: String::new(),
                reason: "no_relays_configured".to_owned(),
            };
        }

        let healthy: Vec<&RelayNode> = inner.relays.iter().filter(|r| r.healthy).collect();
        let (pool, fallback_unhealthy) = if healthy.is_empty() {
            (inner.relays.iter().collect::<Vec<_>>(), true)
        } else {
            (healthy, false)
        };

        let Some(min_tier) = pool.iter().map(|r| r.tier).min() else {
            return SelectionDecision {
                relay: String::new(),
                reason: "empty_pool".to_owned(),
            };
        };
        let tier_pool: Vec<&RelayNode> = pool.into_iter().filter(|r| r.tier == min_tier).collect();
        let fallback_tag = if fallback_unhealthy {
            " fallback=all_unhealthy"
        } else {
            ""
        };

        if tier_pool.len() == 1 {
            let chosen = tier_pool[0];
            return SelectionDecision {
                relay: chosen.addr.clone(),
                reason: format!("tier={min_tier} single_candidate{fallback_tag}"),
            };
        }

        let coord_a = inner.geo.lookup_ip(pa);
        let coord_b = inner.geo.lookup_ip(pb);
        if coord_a.is_some() || coord_b.is_some() {
            let mut scored: Vec<(&RelayNode, f64)> = tier_pool
                .iter()
                .filter_map(|node| {
                    let rc = node.coord?;
                    let dist = match (coord_a, coord_b) {
                        (Some(ca), Some(cb)) => haversine_km(ca, rc) + haversine_km(cb, rc),
                        (Some(ca), None) => haversine_km(ca, rc),
                        (None, Some(cb)) => haversine_km(cb, rc),
                        (None, None) => return None,
                    };
                    Some((*node, dist))
                })
                .collect();

            if !scored.is_empty() {
                scored.sort_by(|a, b| a.1.total_cmp(&b.1));
                let best_dist = scored[0].1;
                let near_ties: Vec<(&RelayNode, f64)> = scored
                    .into_iter()
                    .filter(|(_, d)| *d <= best_dist + GEO_TIE_TOLERANCE_KM)
                    .collect();

                let (chosen, chosen_dist) = if near_ties.len() == 1 {
                    near_ties[0]
                } else if let Some(min_rtt) =
                    near_ties.iter().filter_map(|(n, _)| n.last_rtt_ms).min()
                {
                    let rtt_ties: Vec<(&RelayNode, f64)> = near_ties
                        .iter()
                        .copied()
                        .filter(|(n, _)| n.last_rtt_ms == Some(min_rtt))
                        .collect();
                    let idx = self.rotation.fetch_add(1, Ordering::Relaxed) % rtt_ties.len();
                    rtt_ties[idx]
                } else {
                    let idx = self.rotation.fetch_add(1, Ordering::Relaxed) % near_ties.len();
                    near_ties[idx]
                };

                return SelectionDecision {
                    relay: chosen.addr.clone(),
                    reason: format!(
                        "tier={min_tier} geo_dist_km={chosen_dist:.1} peers_geo={}/2{fallback_tag}",
                        usize::from(coord_a.is_some()) + usize::from(coord_b.is_some()),
                    ),
                };
            }
        }

        let idx = self.rotation.fetch_add(1, Ordering::Relaxed) % tier_pool.len();
        let chosen = tier_pool[idx];
        SelectionDecision {
            relay: chosen.addr.clone(),
            reason: format!("tier={min_tier} round_robin{fallback_tag}"),
        }
    }

    pub fn spawn_health_checker(&self) {
        let router = self.clone();
        tokio::spawn(async move {
            loop {
                let (targets, cfg) = {
                    let inner = router.read_inner();
                    let targets: Vec<(String, String)> = inner
                        .relays
                        .iter()
                        .map(|r| (r.addr.clone(), r.probe_addr.clone()))
                        .collect();
                    (targets, inner.health_cfg.clone())
                };

                if !targets.is_empty() {
                    let outcomes = join_all(
                        targets
                            .into_iter()
                            .map(|(addr, probe_addr)| probe_single_relay(addr, probe_addr, cfg.timeout)),
                    )
                    .await;
                    router.apply_probe_outcomes(outcomes);
                }

                tokio::select! {
                    _ = sleep(cfg.interval) => {}
                    _ = router.probe_notify.notified() => {}
                }
            }
        });
    }

    fn apply_probe_outcomes(&self, outcomes: Vec<ProbeOutcome>) {
        let mut inner = self.write_inner();
        let fail_threshold = inner.health_cfg.fail_threshold;
        let recover_threshold = inner.health_cfg.recover_threshold;
        let outcome_map: HashMap<String, ProbeOutcome> =
            outcomes.into_iter().map(|o| (o.addr.clone(), o)).collect();

        let mut geo_updates: Vec<(usize, IpAddr)> = Vec::new();
        for (idx, relay) in inner.relays.iter_mut().enumerate() {
            let Some(outcome) = outcome_map.get(&relay.addr) else {
                continue;
            };
            if let Some(ip) = outcome.resolved_ip {
                let ip = normalize_ip(ip);
                if relay.resolved_ip != Some(ip) {
                    relay.resolved_ip = Some(ip);
                    geo_updates.push((idx, ip));
                }
            }
            if outcome.ok {
                relay.consecutive_failures = 0;
                relay.consecutive_successes = relay.consecutive_successes.saturating_add(1);
                relay.last_rtt_ms = outcome.rtt_ms;
                if !relay.healthy && relay.consecutive_successes >= recover_threshold {
                    relay.healthy = true;
                    log::info!(
                        "Relay {} marked HEALTHY (tier={}, rtt={}ms)",
                        relay.addr,
                        relay.tier,
                        outcome.rtt_ms.unwrap_or_default()
                    );
                }
            } else {
                relay.consecutive_successes = 0;
                relay.consecutive_failures = relay.consecutive_failures.saturating_add(1);
                if relay.healthy && relay.consecutive_failures >= fail_threshold {
                    relay.healthy = false;
                    relay.last_rtt_ms = None;
                    log::warn!(
                        "Relay {} marked UNHEALTHY (tier={}, consecutive_failures={})",
                        relay.addr,
                        relay.tier,
                        relay.consecutive_failures
                    );
                }
            }
        }

        for (idx, ip) in geo_updates {
            let host = inner.relays[idx].host.clone();
            let explicit_coord = inner.relays[idx].explicit_coord;
            let coord = inner.geo.resolve_relay_coord(&host, Some(ip), explicit_coord);
            inner.relays[idx].coord = coord;
        }

        let any_healthy = inner.relays.iter().any(|r| r.healthy);
        if !inner.relays.is_empty() && !any_healthy {
            if !inner.all_unhealthy_logged {
                log::error!("All configured relays are unhealthy; falling back to full relay list");
                inner.all_unhealthy_logged = true;
            }
        } else {
            inner.all_unhealthy_logged = false;
        }
    }

    fn read_inner(&self) -> std::sync::RwLockReadGuard<'_, RouterInner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_inner(&self) -> std::sync::RwLockWriteGuard<'_, RouterInner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }
}

async fn probe_single_relay(
    addr: String,
    probe_addr: String,
    probe_timeout: Duration,
) -> ProbeOutcome {
    let deadline = Instant::now() + probe_timeout;
    let resolved = match timeout(probe_timeout, lookup_host(&probe_addr)).await {
        Ok(Ok(addrs)) => addrs.collect::<Vec<SocketAddr>>(),
        _ => {
            return ProbeOutcome {
                addr,
                ok: false,
                rtt_ms: None,
                resolved_ip: None,
            };
        }
    };

    let first_ip = resolved.first().map(|s| normalize_ip(s.ip()));
    let remaining = deadline.saturating_duration_since(Instant::now());
    if !remaining.is_zero() {
        let mut attempts = FuturesUnordered::new();
        for sock_addr in resolved.into_iter().take(8) {
            attempts.push(async move {
                let start = Instant::now();
                let res = timeout(remaining, TcpStream::connect(sock_addr)).await;
                (sock_addr, start.elapsed().as_millis() as u64, res)
            });
        }
        while let Some((sock_addr, rtt_ms, res)) = attempts.next().await {
            if let Ok(Ok(stream)) = res {
                drop(stream);
                return ProbeOutcome {
                    addr,
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    resolved_ip: Some(normalize_ip(sock_addr.ip())),
                };
            }
        }
    }

    ProbeOutcome {
        addr,
        ok: false,
        rtt_ms: None,
        resolved_ip: first_ip,
    }
}

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match to_ipv4_mapped(v6) {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn to_ipv4_mapped(v6: Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let segs = v6.segments();
    if segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
        Some(std::net::Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ))
    } else {
        None
    }
}

pub fn haversine_km(a: GeoCoord, b: GeoCoord) -> f64 {
    let d_lat = (b.lat - a.lat).to_radians();
    let d_lon = (b.lon - a.lon).to_radians();
    let lat1 = a.lat.to_radians();
    let lat2 = b.lat.to_radians();
    let h = (d_lat / 2.0).sin().powi(2) + lat1.cos() * lat2.cos() * (d_lon / 2.0).sin().powi(2);
    2.0 * EARTH_RADIUS_KM * h.sqrt().min(1.0).asin()
}

fn parse_relay_specs(spec: &str, geo: &GeoIpState) -> Vec<RelayNode> {
    let mut nodes = Vec::new();
    let mut seen = HashSet::new();
    for raw in spec.split(',') {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        let (addr_part, meta_part) = match entry.split_once('@') {
            Some((a, m)) => (a.trim(), Some(m.trim())),
            None => (entry, None),
        };
        let Some((host, probe_addr)) =
            extract_host_and_probe_addr(addr_part, config::RELAY_PORT as u16)
        else {
            log::error!("Invalid relay server entry ignored: {}", entry);
            continue;
        };
        if !seen.insert(addr_part.to_owned()) {
            continue;
        }
        let (tier, explicit_coord) = parse_relay_meta(meta_part.unwrap_or(""));
        let resolved_ip = parse_literal_ip(&host);
        let coord = geo.resolve_relay_coord(&host, resolved_ip, explicit_coord);
        nodes.push(RelayNode {
            addr: addr_part.to_owned(),
            host,
            probe_addr,
            tier,
            explicit_coord,
            resolved_ip,
            coord,
            healthy: true,
            consecutive_failures: 0,
            consecutive_successes: 0,
            last_rtt_ms: None,
        });
    }
    nodes
}

fn parse_relay_meta(meta: &str) -> (u32, Option<GeoCoord>) {
    let mut tier: u32 = 1;
    let mut lat: Option<f64> = None;
    let mut lon: Option<f64> = None;
    for pair in meta.split(';') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        match k.as_str() {
            "tier" | "priority" | "p" => {
                if let Ok(parsed) = v.parse::<u32>() {
                    tier = parsed;
                }
            }
            "lat" => {
                lat = v.parse::<f64>().ok();
            }
            "lon" | "lng" => {
                lon = v.parse::<f64>().ok();
            }
            _ => {}
        }
    }
    let coord = match (lat, lon) {
        (Some(la), Some(lo)) => GeoCoord::new(la, lo),
        _ => None,
    };
    (tier, coord)
}

fn extract_host_and_probe_addr(addr: &str, default_port: u16) -> Option<(String, String)> {
    if addr.is_empty() || addr.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return None;
    }
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        if after.is_empty() {
            return Some((host.to_owned(), format!("[{host}]:{default_port}")));
        }
        let port_str = after.strip_prefix(':')?;
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host.to_owned(), format!("[{host}]:{port}")));
    }

    if addr.parse::<Ipv6Addr>().is_ok() {
        return Some((addr.to_owned(), format!("[{addr}]:{default_port}")));
    }

    if let Some((host, port_str)) = addr.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host.to_owned(), format!("{host}:{port}")));
    }

    Some((addr.to_owned(), format!("{addr}:{default_port}")))
}

fn parse_literal_ip(host: &str) -> Option<IpAddr> {
    host.parse::<IpAddr>().ok().map(normalize_ip)
}

fn parse_geoip_overrides(spec: &str) -> HashMap<String, GeoCoord> {
    let mut map = HashMap::new();
    for item in spec.split([';', '\n']) {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let Some((host, coords)) = item.split_once('=') else {
            continue;
        };
        let Some((lat_s, lon_s)) = coords.split_once(',') else {
            continue;
        };
        let (Ok(lat), Ok(lon)) = (lat_s.trim().parse::<f64>(), lon_s.trim().parse::<f64>()) else {
            continue;
        };
        if let Some(coord) = GeoCoord::new(lat, lon) {
            let key = host.trim();
            if !key.is_empty() {
                map.insert(key.to_owned(), coord);
            }
        }
    }
    map
}

fn load_geoip_reader(
    explicit_path: Option<&str>,
) -> (Option<Arc<maxminddb::Reader<Vec<u8>>>>, Option<PathBuf>) {
    if let Some(path_str) = explicit_path {
        let path = PathBuf::from(path_str.trim());
        match maxminddb::Reader::open_readfile(&path) {
            Ok(reader) => {
                log::info!("Loaded GeoIP database from {}", path.display());
                return (Some(Arc::new(reader)), Some(path));
            }
            Err(err) => {
                log::warn!("Failed to load GeoIP database {}: {}", path.display(), err);
                return (None, None);
            }
        }
    }

    for candidate in DEFAULT_GEOIP_CANDIDATES {
        let path = Path::new(candidate);
        if path.is_file() {
            match maxminddb::Reader::open_readfile(path) {
                Ok(reader) => {
                    log::info!("Auto-loaded GeoIP database from {}", path.display());
                    return (Some(Arc::new(reader)), Some(path.to_path_buf()));
                }
                Err(err) => {
                    log::warn!(
                        "Failed to auto-load GeoIP database {}: {}",
                        path.display(),
                        err
                    );
                }
            }
        }
    }
    (None, None)
}

fn parse_u64_arg(name: &str, default: u64) -> u64 {
    get_arg(name).trim().parse::<u64>().unwrap_or(default)
}

fn parse_u32_arg(name: &str, default: u32) -> u32 {
    get_arg(name).trim().parse::<u32>().unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn make_router(spec: &str, overrides: &str, fail_threshold: u32) -> RelayRouter {
        RelayRouter::new(
            spec,
            None,
            overrides.to_owned(),
            HealthCheckConfig {
                interval: Duration::from_secs(5),
                timeout: Duration::from_secs(1),
                fail_threshold,
                recover_threshold: 1,
            },
        )
    }

    #[test]
    fn parses_plain_tiered_and_explicit_geo_specs() {
        let router = make_router(
            "222.186.150.20:21117@tier=1;lat=32.06;lon=118.79, 160.202.237.86@tier=1, 42.193.20.136:21117@tier=2",
            "160.202.237.86=30.59,114.30",
            2,
        );
        let inner = router.read_inner();
        assert_eq!(inner.relays.len(), 3);
        assert_eq!(inner.relays[0].addr, "222.186.150.20:21117");
        assert_eq!(inner.relays[0].probe_addr, "222.186.150.20:21117");
        assert_eq!(inner.relays[0].tier, 1);
        assert_eq!(inner.relays[0].coord, GeoCoord::new(32.06, 118.79));
        assert_eq!(inner.relays[1].addr, "160.202.237.86");
        assert_eq!(inner.relays[1].probe_addr, "160.202.237.86:21117");
        assert_eq!(inner.relays[1].coord, GeoCoord::new(30.59, 114.30));
        assert_eq!(inner.relays[2].tier, 2);
    }

    #[test]
    fn geo_selection_picks_closest_relay_within_best_tier() {
        // 0.6 Jiangsu (tier 1), 0.4 Hubei (tier 1), 0.1 Guangzhou (tier 2)
        let spec = "222.186.150.20:21117@tier=1;lat=32.06;lon=118.79,160.202.237.86:21117@tier=1;lat=30.59;lon=114.30,42.193.20.136:21117@tier=2;lat=23.13;lon=113.26";
        // Peer A Shanghai (31.23, 121.47), Peer B Suzhou (31.30, 120.58)
        // Peer C Changsha (28.23, 112.94), Peer D Guangzhou (23.13, 113.26)
        let overrides = "1.1.1.1=31.23,121.47;1.1.1.2=31.30,120.58;2.2.2.1=28.23,112.94;2.2.2.2=23.13,113.26";
        let router = make_router(spec, overrides, 2);

        let sh_sz = router.select_relay(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 2)),
        );
        assert_eq!(sh_sz, "222.186.150.20:21117");

        // Even though Peer D is in Guangzhou (same city as tier 2), tier 1 healthy Hubei wins.
        let cs_gz = router.select_relay(
            IpAddr::V4(Ipv4Addr::new(2, 2, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
        );
        assert_eq!(cs_gz, "160.202.237.86:21117");
    }

    #[test]
    fn health_check_evicts_after_threshold_and_fails_over_tiers() {
        let spec = "222.186.150.20:21117@tier=1;lat=32.06;lon=118.79,160.202.237.86:21117@tier=1;lat=30.59;lon=114.30,42.193.20.136:21117@tier=2;lat=23.13;lon=113.26";
        let overrides = "1.1.1.1=31.23,121.47;1.1.1.2=31.30,120.58";
        let router = make_router(spec, overrides, 2);
        let pa = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let pb = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 2));

        // Single failure on 0.6 should not evict yet (threshold=2)
        router.apply_probe_outcomes(vec![
            ProbeOutcome {
                addr: "222.186.150.20:21117".to_owned(),
                ok: false,
                rtt_ms: None,
                resolved_ip: None,
            },
            ProbeOutcome {
                addr: "160.202.237.86:21117".to_owned(),
                ok: true,
                rtt_ms: Some(20),
                resolved_ip: None,
            },
            ProbeOutcome {
                addr: "42.193.20.136:21117".to_owned(),
                ok: true,
                rtt_ms: Some(15),
                resolved_ip: None,
            },
        ]);
        assert_eq!(router.select_relay(pa, pb), "222.186.150.20:21117");

        // Second consecutive failure evicts 0.6 -> routes to 0.4
        router.apply_probe_outcomes(vec![
            ProbeOutcome {
                addr: "222.186.150.20:21117".to_owned(),
                ok: false,
                rtt_ms: None,
                resolved_ip: None,
            },
            ProbeOutcome {
                addr: "160.202.237.86:21117".to_owned(),
                ok: true,
                rtt_ms: Some(20),
                resolved_ip: None,
            },
            ProbeOutcome {
                addr: "42.193.20.136:21117".to_owned(),
                ok: true,
                rtt_ms: Some(15),
                resolved_ip: None,
            },
        ]);
        assert_eq!(router.select_relay(pa, pb), "160.202.237.86:21117");

        // Now fail 0.4 twice -> falls over to tier 2 (0.1)
        for _ in 0..2 {
            router.apply_probe_outcomes(vec![
                ProbeOutcome {
                    addr: "222.186.150.20:21117".to_owned(),
                    ok: false,
                    rtt_ms: None,
                    resolved_ip: None,
                },
                ProbeOutcome {
                    addr: "160.202.237.86:21117".to_owned(),
                    ok: false,
                    rtt_ms: None,
                    resolved_ip: None,
                },
                ProbeOutcome {
                    addr: "42.193.20.136:21117".to_owned(),
                    ok: true,
                    rtt_ms: Some(15),
                    resolved_ip: None,
                },
            ]);
        }
        assert_eq!(router.select_relay(pa, pb), "42.193.20.136:21117");

        // Recover 0.6 -> immediately returns to 0.6
        router.apply_probe_outcomes(vec![ProbeOutcome {
            addr: "222.186.150.20:21117".to_owned(),
            ok: true,
            rtt_ms: Some(18),
            resolved_ip: None,
        }]);
        assert_eq!(router.select_relay(pa, pb), "222.186.150.20:21117");
    }

    #[test]
    fn all_unhealthy_fails_open_to_configured_relays() {
        let router = make_router("1.1.1.1:21117@tier=1,2.2.2.2:21117@tier=2", "", 1);
        router.apply_probe_outcomes(vec![
            ProbeOutcome {
                addr: "1.1.1.1:21117".to_owned(),
                ok: false,
                rtt_ms: None,
                resolved_ip: None,
            },
            ProbeOutcome {
                addr: "2.2.2.2:21117".to_owned(),
                ok: false,
                rtt_ms: None,
                resolved_ip: None,
            },
        ]);
        let decision = router.select_relay_with_reason(
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),
        );
        assert_eq!(decision.relay, "1.1.1.1:21117");
        assert!(decision.reason.contains("all_unhealthy"));
    }

    #[test]
    fn ipv4_mapped_ipv6_is_normalized() {
        let mapped = IpAddr::V6("::ffff:1.1.1.1".parse().unwrap());
        assert_eq!(normalize_ip(mapped), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn extract_host_and_probe_handles_ipv4_ipv6_and_domains() {
        assert_eq!(
            extract_host_and_probe_addr("relay.example.com", 21117),
            Some(("relay.example.com".to_owned(), "relay.example.com:21117".to_owned()))
        );
        assert_eq!(
            extract_host_and_probe_addr("222.186.150.20:21117", 21117),
            Some(("222.186.150.20".to_owned(), "222.186.150.20:21117".to_owned()))
        );
        assert_eq!(
            extract_host_and_probe_addr("[2001:db8::1]:21117", 21117),
            Some(("2001:db8::1".to_owned(), "[2001:db8::1]:21117".to_owned()))
        );
        assert_eq!(
            extract_host_and_probe_addr("2001:db8::1", 21117),
            Some(("2001:db8::1".to_owned(), "[2001:db8::1]:21117".to_owned()))
        );
        assert_eq!(extract_host_and_probe_addr("bad host:21117", 21117), None);
        assert_eq!(extract_host_and_probe_addr("1.2.3.4:0", 21117), None);
    }

    #[hbb_common::tokio::test]
    async fn live_tcp_probe_marks_listener_up_and_closed_port_down() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let up_res = probe_single_relay(
            up_addr.to_string(),
            up_addr.to_string(),
            Duration::from_secs(2),
        )
        .await;
        let down_res = probe_single_relay(
            dead_addr.to_string(),
            dead_addr.to_string(),
            Duration::from_secs(2),
        )
        .await;
        let _ = accept_task.await;

        assert!(up_res.ok);
        assert!(up_res.rtt_ms.is_some());
        assert!(!down_res.ok);
    }
}
