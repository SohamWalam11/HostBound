//! Network allowlist for WASI 0.2 components ([`WasiPolicy::network`]).
//!
//! [`WasiPolicy::network`]: crate::WasiPolicy::network

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The hook type stored by [`Sandbox::on_network`](crate::Sandbox::on_network).
pub(crate) type Hook = Arc<dyn Fn(&NetworkEvent) -> bool + Send + Sync>;

/// How a component wants to use a socket address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NetworkUse {
    /// Bind a TCP socket to a local address (also done implicitly before
    /// a connect or listen).
    TcpBind,
    /// Put a TCP socket in listening mode.
    TcpListen,
    /// Accept a connection from a remote address.
    TcpAccept,
    /// Connect a TCP socket to a remote address.
    TcpConnect,
    /// Bind a UDP socket to a local address.
    UdpBind,
    /// Send a UDP datagram to a remote address.
    UdpSend,
    /// Receive a UDP datagram from a remote address.
    UdpReceive,
}

impl NetworkUse {
    /// Whether this use involves a remote peer (connect, accept, send,
    /// receive), as opposed to a local bind or listen.
    pub fn is_remote(self) -> bool {
        matches!(
            self,
            Self::TcpConnect | Self::TcpAccept | Self::UdpSend | Self::UdpReceive
        )
    }

    /// Short name such as `"tcp-connect"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TcpBind => "tcp-bind",
            Self::TcpListen => "tcp-listen",
            Self::TcpAccept => "tcp-accept",
            Self::TcpConnect => "tcp-connect",
            Self::UdpBind => "udp-bind",
            Self::UdpSend => "udp-send",
            Self::UdpReceive => "udp-receive",
        }
    }
}

/// One use of a socket address by a component, passed to
/// [`Sandbox::on_network`](crate::Sandbox::on_network).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetworkEvent {
    /// The address being used: the local address for binds and listens,
    /// the remote one otherwise.
    pub addr: SocketAddr,
    /// What the component is doing with it.
    pub kind: NetworkUse,
    /// Whether the policy's allowlist grants it.
    pub granted: bool,
}

impl NetworkEvent {
    pub(crate) fn new(
        addr: SocketAddr,
        use_: wasmtime_wasi::sockets::SocketAddrUse,
        granted: bool,
    ) -> Self {
        use wasmtime_wasi::sockets::SocketAddrUse as U;
        let kind = match use_ {
            U::TcpBind => NetworkUse::TcpBind,
            U::TcpListen => NetworkUse::TcpListen,
            U::TcpAccept => NetworkUse::TcpAccept,
            U::TcpConnect => NetworkUse::TcpConnect,
            U::UdpBind => NetworkUse::UdpBind,
            U::UdpSend => NetworkUse::UdpSend,
            U::UdpReceive => NetworkUse::UdpReceive,
        };
        Self {
            addr,
            kind,
            granted,
        }
    }
}

/// A [`Sandbox::on_network`](crate::Sandbox::on_network) hook that logs
/// every socket use and limits how many the allowlist may grant.
///
/// ```
/// use std::sync::Arc;
/// # fn main() -> Result<(), hostbound::Error> {
/// # let mut policy = hostbound::Policy::default();
/// # policy.enable_wasi().network = vec!["127.0.0.1:8080".into()];
/// let mut sandbox: hostbound::Sandbox = hostbound::Sandbox::new(policy)?;
/// let guard = Arc::new(hostbound::NetworkGuard::new().max_uses(10).per_second(5));
/// let g = guard.clone();
/// sandbox.on_network(move |event| g.check(event));
/// // ... run components ...
/// for event in guard.events() {
///     println!("{} {} granted={}", event.kind.as_str(), event.addr, event.granted);
/// }
/// # Ok(()) }
/// ```
///
/// Counts are shared by every run of the sandbox it is attached to. Attach a
/// new guard (or call [`NetworkGuard::reset`]) to start again.
#[derive(Debug, Default)]
pub struct NetworkGuard {
    max_uses: Option<u64>,
    per_second: Option<u32>,
    max_log: Option<usize>,
    state: Mutex<GuardState>,
}

#[derive(Debug, Default)]
struct GuardState {
    used: u64,
    window_start: Option<Instant>,
    in_window: u32,
    log: Vec<NetworkEvent>,
    dropped: u64,
}

impl NetworkGuard {
    /// No limits, and a log of up to 10,000 events.
    pub fn new() -> Self {
        Self {
            max_log: Some(10_000),
            ..Self::default()
        }
    }

    /// At most `n` granted connects, accepts, sends and receives in total.
    pub fn max_uses(mut self, n: u64) -> Self {
        self.max_uses = Some(n);
        self
    }

    /// At most `n` granted connects, accepts, sends and receives in any
    /// one-second window.
    pub fn per_second(mut self, n: u32) -> Self {
        self.per_second = Some(n);
        self
    }

    /// Keep at most `n` events in the log (later ones are counted, not kept).
    pub fn max_log(mut self, n: usize) -> Self {
        self.max_log = Some(n);
        self
    }

    /// Records `event` and decides whether it may go ahead.
    ///
    /// Only granted uses with a remote peer ([`NetworkUse::is_remote`]) count
    /// against the limits. Binds and listens (including the implicit bind
    /// before every connect) and uses the policy denied are logged only.
    pub fn check(&self, event: &NetworkEvent) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let mut allow = event.granted;
        if allow && event.kind.is_remote() {
            if self.max_uses.is_some_and(|max| s.used >= max) {
                allow = false;
            }
            if let Some(rate) = self.per_second {
                let now = Instant::now();
                match s.window_start {
                    Some(t) if now.duration_since(t) < Duration::from_secs(1) => {}
                    _ => {
                        s.window_start = Some(now);
                        s.in_window = 0;
                    }
                }
                if s.in_window >= rate {
                    allow = false;
                }
            }
            if allow {
                s.used += 1;
                s.in_window += 1;
            }
        }
        if self.max_log.is_none_or(|max| s.log.len() < max) {
            let mut logged = event.clone();
            logged.granted = allow;
            s.log.push(logged);
        } else {
            s.dropped += 1;
        }
        allow
    }

    /// The events so far, with `granted` set to the final decision (the
    /// allowlist *and* this guard's limits).
    pub fn events(&self) -> Vec<NetworkEvent> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .log
            .clone()
    }

    /// Events not kept because the log was full.
    pub fn dropped_events(&self) -> u64 {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).dropped
    }

    /// Clears the counts and the log.
    pub fn reset(&self) {
        *self.state.lock().unwrap_or_else(|p| p.into_inner()) = GuardState::default();
    }
}

/// One allowed destination: an address block and an optional port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Grant {
    net: IpAddr,
    prefix: u8,
    port: Option<u16>,
}

impl Grant {
    /// Parses `ADDR`, `ADDR:PORT`, `ADDR/PREFIX`, `ADDR/PREFIX:PORT` (IPv4) or
    /// `ADDR`, `ADDR/PREFIX`, `[ADDR]:PORT`, `[ADDR/PREFIX]:PORT` (IPv6).
    pub(crate) fn parse(s: &str) -> Result<Grant, String> {
        let s = s.trim();
        let bad = || format!("`{s}` is not an address, CIDR block or `address:port`");
        let (block, port) = if let Some(rest) = s.strip_prefix('[') {
            let (inner, after) = rest.split_once(']').ok_or_else(bad)?;
            let port = match after {
                "" => None,
                p => Some(p.strip_prefix(':').ok_or_else(bad)?),
            };
            (inner, port)
        } else if s.matches(':').count() == 1 {
            let (a, p) = s.split_once(':').ok_or_else(bad)?;
            (a, Some(p))
        } else {
            (s, None)
        };
        let port = match port {
            None => None,
            Some(p) => Some(p.parse::<u16>().map_err(|_| bad())?),
        };
        let (addr, prefix) = match block.split_once('/') {
            Some((a, p)) => (a, Some(p.parse::<u8>().map_err(|_| bad())?)),
            None => (block, None),
        };
        let net: IpAddr = addr.parse().map_err(|_| bad())?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(format!("`{s}`: prefix /{prefix} is longer than {max} bits"));
        }
        Ok(Grant { net, prefix, port })
    }

    pub(crate) fn matches(&self, addr: SocketAddr) -> bool {
        if self.port.is_some_and(|p| p != addr.port()) {
            return false;
        }
        match (self.net, addr.ip()) {
            (IpAddr::V4(n), IpAddr::V4(a)) => same_prefix(
                u128::from(u32::from(n)),
                u128::from(u32::from(a)),
                32,
                self.prefix,
            ),
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                same_prefix(u128::from(n), u128::from(a), 128, self.prefix)
            }
            _ => false,
        }
    }
}

/// Whether a socket use is allowed. Grants name *remote* destinations:
/// connecting, sending, receiving from and accepting a peer must match one.
/// Binding a local address is allowed only for an ephemeral port (port 0),
/// which is what `connect` and `send` do implicitly; binding a fixed port or
/// listening (running a server) needs the local address itself to be granted.
pub(crate) fn allowed(
    grants: &[Grant],
    addr: SocketAddr,
    use_: wasmtime_wasi::sockets::SocketAddrUse,
) -> bool {
    use wasmtime_wasi::sockets::SocketAddrUse as U;
    let granted = grants.iter().any(|g| g.matches(addr));
    match use_ {
        U::TcpBind | U::UdpBind => addr.port() == 0 || granted,
        _ => granted,
    }
}

fn same_prefix(net: u128, addr: u128, bits: u8, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let shift = u32::from(bits - prefix);
    (net >> shift) == (addr >> shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(grant: &str, addr: &str) -> bool {
        Grant::parse(grant).unwrap().matches(addr.parse().unwrap())
    }

    #[test]
    fn matching() {
        assert!(m("127.0.0.1:8080", "127.0.0.1:8080"));
        assert!(!m("127.0.0.1:8080", "127.0.0.1:8081"));
        assert!(m("10.0.0.0/8", "10.200.3.4:1"));
        assert!(!m("10.0.0.0/8", "11.0.0.1:1"));
        assert!(m("10.0.0.0/8:443", "10.1.1.1:443"));
        assert!(!m("10.0.0.0/8:443", "10.1.1.1:80"));
        assert!(m("::1", "[::1]:5"));
        assert!(m("[fd00::/8]:443", "[fd12::1]:443"));
        assert!(!m("[fd00::/8]:443", "[fe80::1]:443"));
        assert!(!m("127.0.0.1", "[::1]:5"));
        assert!(m("0.0.0.0/0", "8.8.8.8:53"));
    }

    #[test]
    fn binds_and_listens() {
        use wasmtime_wasi::sockets::SocketAddrUse as U;
        let g = vec![Grant::parse("10.0.0.5:443").unwrap()];
        let a = |s: &str| s.parse().unwrap();
        assert!(
            allowed(&g, a("0.0.0.0:0"), U::TcpBind),
            "implicit bind for connect"
        );
        assert!(!allowed(&g, a("0.0.0.0:8080"), U::TcpBind), "server port");
        assert!(!allowed(&g, a("0.0.0.0:0"), U::TcpListen));
        assert!(allowed(&g, a("10.0.0.5:443"), U::TcpConnect));
        assert!(!allowed(&g, a("10.0.0.6:443"), U::TcpConnect));
        assert!(!allowed(&g, a("8.8.8.8:53"), U::UdpSend));
    }

    fn event(granted: bool) -> NetworkEvent {
        NetworkEvent {
            addr: "127.0.0.1:80".parse().unwrap(),
            kind: NetworkUse::TcpConnect,
            granted,
        }
    }

    #[test]
    fn guard_quota_and_log() {
        let g = NetworkGuard::new().max_uses(2);
        assert!(g.check(&event(true)));
        assert!(!g.check(&event(false))); // denied by policy: logged, not counted
        assert!(g.check(&event(true)));
        assert!(!g.check(&event(true))); // over quota
        let granted: Vec<bool> = g.events().iter().map(|e| e.granted).collect();
        assert_eq!(granted, [true, false, true, false]);
        g.reset();
        assert!(g.check(&event(true)));
    }

    #[test]
    fn guard_rate_limit() {
        let g = NetworkGuard::new().per_second(2);
        assert!(g.check(&event(true)));
        assert!(g.check(&event(true)));
        assert!(!g.check(&event(true)));
    }

    #[test]
    fn guard_log_is_bounded() {
        let g = NetworkGuard::new().max_log(1);
        g.check(&event(true));
        g.check(&event(true));
        assert_eq!(g.events().len(), 1);
        assert_eq!(g.dropped_events(), 1);
    }

    #[test]
    fn rejects_garbage() {
        for g in [
            "",
            "localhost",
            "1.2.3.4:x",
            "1.2.3.4/33",
            "[::1",
            "::1/129",
            "1.2.3.4:1:2",
        ] {
            assert!(Grant::parse(g).is_err(), "{g}");
        }
    }
}
