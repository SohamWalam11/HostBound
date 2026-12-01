//! Network allowlist for WASI 0.2 components ([`WasiPolicy::network`]).
//!
//! [`WasiPolicy::network`]: crate::WasiPolicy::network

use std::net::{IpAddr, SocketAddr};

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
