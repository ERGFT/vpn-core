// SPDX-License-Identifier: GPL-3.0-or-later
//! Single-peer WireGuard packet tunnel. The caller owns the virtual
//! interface, addresses, routes and DNS. Dropping the run future closes UDP.
use crate::{app::access::IpNet, net_protect};
use boringtun::noise::{Tunn, TunnResult};
pub use boringtun::x25519::{PublicKey, StaticSecret};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{net::UdpSocket, sync::mpsc};

/// Raw IPv4/IPv6 packets only, without an address-family prefix.
pub struct Peer {
    tunnel: Tunn,
    allowed: Vec<IpNet>,
    socket: UdpSocket,
    endpoint: SocketAddr,
}

impl Peer {
    /// A fixed numeric endpoint prevents implicit DNS requests outside the tunnel.
    pub async fn connect(
        endpoint: SocketAddr,
        private: StaticSecret,
        public: PublicKey,
        psk: Option<[u8; 32]>,
        keepalive: Option<u16>,
        allowed: Vec<IpNet>,
    ) -> io::Result<Self> {
        let bind = if endpoint.is_ipv4() {
            SocketAddr::from(([0; 4], 0))
        } else {
            SocketAddr::from(([0; 16], 0))
        };
        Self::with_socket(
            net_protect::udp_bind(bind)?,
            endpoint,
            private,
            public,
            psk,
            keepalive,
            allowed,
        )
        .await
    }

    async fn with_socket(
        socket: UdpSocket,
        endpoint: SocketAddr,
        private: StaticSecret,
        public: PublicKey,
        psk: Option<[u8; 32]>,
        keepalive: Option<u16>,
        allowed: Vec<IpNet>,
    ) -> io::Result<Self> {
        if allowed.is_empty()
            || endpoint.port() == 0
            || endpoint.ip().is_unspecified()
            || public.as_bytes() == &[0; 32]
            || private.as_bytes() == &[0; 32]
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WireGuard: invalid endpoint, key or empty AllowedIPs",
            ));
        }
        socket.connect(endpoint).await?;
        let tunnel = Tunn::new(
            private,
            public,
            psk,
            keepalive.filter(|&s| s != 0),
            rand::random::<u32>() >> 8,
            None,
        );
        Ok(Self {
            tunnel,
            allowed,
            socket,
            endpoint,
        })
    }

    /// Drive handshakes, timers and packet I/O until either channel closes.
    /// Drop invalid and out-of-policy datagrams, including unsolicited sources.
    /// Keep processing timers if the app cannot drain its inbound queue.
    pub async fn run(
        mut self,
        mut outbound: mpsc::Receiver<Vec<u8>>,
        inbound: mpsc::Sender<Vec<u8>>,
    ) -> io::Result<()> {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut rx = vec![0; 65536];
        let mut buf = vec![0; 65536 + 256];
        let allowed = |ip: IpAddr| self.allowed.iter().any(|net| net.contains(ip));
        loop {
            let mut action = tokio::select! {
                _=inbound.closed()=>return Ok(()),
                _=tick.tick()=>self.tunnel.update_timers(&mut buf),
                packet=outbound.recv()=>{
                    let Some(packet)=packet else{return Ok(())};
                    if packet.len()>65472 || !Tunn::dst_address(&packet).is_some_and(allowed){continue}
                    self.tunnel.encapsulate(&packet,&mut buf)
                }
                n=self.socket.recv(&mut rx)=>{
                    let n=n?;
                    if n==0{continue}
                    self.tunnel.decapsulate(Some(self.endpoint.ip()),&rx[..n],&mut buf)
                }
            };
            loop {
                match action {
                    TunnResult::Done | TunnResult::Err(_) => break,
                    TunnResult::WriteToTunnelV4(packet, src) => {
                        if allowed(src.into()) {
                            let _ = inbound.try_send(packet.to_vec());
                        }
                        break;
                    }
                    TunnResult::WriteToTunnelV6(packet, src) => {
                        if allowed(src.into()) {
                            let _ = inbound.try_send(packet.to_vec());
                        }
                        break;
                    }
                    TunnResult::WriteToNetwork(datagram) => {
                        self.socket.send(datagram).await?;
                        action = self.tunnel.decapsulate(None, &[], &mut buf);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn local_peers_exchange_only_allowed_packets() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (aa, ba) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let ka = StaticSecret::from(rand::random::<[u8; 32]>());
        let kb = StaticSecret::from(rand::random::<[u8; 32]>());
        let pa = PublicKey::from(&ka);
        let left = Peer::with_socket(
            a,
            ba,
            ka,
            PublicKey::from(&kb),
            None,
            None,
            vec!["10.0.0.2".parse().unwrap()],
        )
        .await
        .unwrap();
        let right = Peer::with_socket(b, aa, kb, pa, None, None, vec!["10.0.0.1".parse().unwrap()])
            .await
            .unwrap();
        let (at, ar) = mpsc::channel(4);
        let (bt, br) = mpsc::channel(4);
        let (to_a, mut from_b) = mpsc::channel(4);
        let (to_b, mut from_a) = mpsc::channel(4);
        let la = tokio::spawn(left.run(ar, to_a));
        let lb = tokio::spawn(right.run(br, to_b));
        let packet = |a, b| {
            vec![
                0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, a, 10, 0, 0, b,
            ]
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            at.send(packet(1, 3)).await.unwrap();
            at.send(packet(3, 2)).await.unwrap();
            at.send(packet(1, 2)).await.unwrap();
            assert_eq!(from_a.recv().await.unwrap(), packet(1, 2));
            bt.send(packet(2, 1)).await.unwrap();
            assert_eq!(from_b.recv().await.unwrap(), packet(2, 1));
            drop((at, bt));
            la.await.unwrap().unwrap();
            lb.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }
}
