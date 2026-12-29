// SPDX-License-Identifier: GPL-3.0-or-later
//! OpenVPN 3 client for hosts that own an L3 tunnel. No shell, system
//! route changes or implicit loading of files referenced by profiles.
use openvpn_connect::{Client, Config, EventHandler, ExternalTun, ExternalTunIo};
pub use openvpn_connect::{
    Credentials, Evaluation, Event, ExternalTunConfig, ExternalTunInfo, ExternalTunStartConfig,
    Result, Status,
};
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

/// The application installs the negotiated addresses, routes, MTU and DNS
/// before returning interface information. Callbacks run on native threads.
pub trait Platform: Send + Sync + 'static {
    fn protect(&self, socket: isize, remote: &str, ipv6: bool) -> bool;
    fn start(
        &self,
        settings: &ExternalTunStartConfig,
    ) -> std::result::Result<ExternalTunInfo, String>;
    fn stop(&self);
    fn packet(&self, packet: &[u8]) -> bool;
    fn event(&self, event: Event);
}
#[derive(Default)]
struct State {
    info: ExternalTunInfo,
    io: Option<ExternalTunIo>,
}
struct Adapter {
    app: Arc<dyn Platform>,
    state: Arc<Mutex<State>>,
}
impl Adapter {
    fn clear(&self) {
        let old = std::mem::take(
            &mut *self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if old.io.is_some() {
            self.app.stop()
        }
    }
}
impl EventHandler for Adapter {
    fn event(&self, event: Event) {
        self.app.event(event)
    }
    fn socket_protect(&self, socket: isize, remote: &str, ipv6: bool) -> bool {
        self.app.protect(socket, remote, ipv6)
    }
    fn external_tun(&self) -> Option<&dyn ExternalTun> {
        Some(self)
    }
}
impl ExternalTun for Adapter {
    fn configure(&self, cfg: &ExternalTunConfig) -> bool {
        cfg.layer == 3
    }
    fn start(&self, cfg: &ExternalTunStartConfig, io: ExternalTunIo) {
        self.clear();
        let info = match self.app.start(cfg) {
            Ok(info) => info,
            Err(_) => {
                self.app.stop();
                let _ = io.error("platform tunnel setup failed");
                return;
            }
        };
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = State {
            info,
            io: Some(io.clone()),
        };
        if io
            .pre_tun_config()
            .and_then(|_| io.pre_route_config())
            .and_then(|_| io.connected())
            .is_err()
        {
            self.clear();
            let _ = io.error("platform tunnel not ready");
        }
    }
    fn stop(&self) {
        self.clear()
    }
    fn set_disconnect(&self) {
        self.clear()
    }
    fn send(&self, packet: &[u8]) -> bool {
        self.app.packet(packet)
    }
    fn info(&self) -> ExternalTunInfo {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .info
            .clone()
    }
}

/// A prepared single-use OpenVPN client. Clone to control a running session.
#[derive(Clone)]
pub struct Session {
    client: Client,
    state: Arc<Mutex<State>>,
}
impl Session {
    /// Evaluate an inline .ovpn document without following file references.
    pub fn prepare(profile: String, app: Arc<dyn Platform>) -> Result<(Self, Evaluation)> {
        let state = Arc::new(Mutex::new(State::default()));
        let mut config = Config::new(profile);
        config.connection_timeout_seconds = 30;
        config.enable_legacy_algorithms = false;
        config.enable_non_preferred_data_channel_algorithms = false;
        let result = Client::new(Adapter {
            app,
            state: state.clone(),
        })
        .and_then(|client| {
            let evaluation = client.evaluate(&config)?;
            Ok((Self { client, state }, evaluation))
        });
        config.content.zeroize();
        result
    }
    pub fn credentials(&self, credentials: &Credentials) -> Result<Status> {
        self.client.provide_credentials(credentials)
    }
    /// Blocking. Use a dedicated worker thread. Call stop from a clone.
    pub fn connect(&self) -> Result<Status> {
        self.client.connect()
    }
    pub fn stop(&self) {
        self.client.stop()
    }
    pub fn network_changed(&self) {
        self.client.reconnect(0)
    }
    /// Send an IP packet from the application interface into the VPN.
    pub fn send(&self, packet: &[u8]) -> Result<()> {
        if packet.len() > 65535
            || !matches!(packet.first().map(|b|b>>4),Some(4) if packet.len()>=20)
                && !matches!(packet.first().map(|b|b>>4),Some(6) if packet.len()>=40)
        {
            return Err(openvpn_connect::Error::InvalidState(
                "expected an IPv4 or IPv6 packet",
            ));
        }
        let io = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .io
            .clone()
            .ok_or(openvpn_connect::Error::SessionClosed)?;
        io.receive(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Host;
    impl Platform for Host {
        fn protect(&self, _: isize, _: &str, _: bool) -> bool {
            false
        }
        fn start(
            &self,
            _: &ExternalTunStartConfig,
        ) -> std::result::Result<ExternalTunInfo, String> {
            Err("offline".into())
        }
        fn stop(&self) {}
        fn event(&self, _: Event) {}
        fn packet(&self, _: &[u8]) -> bool {
            false
        }
    }
    #[test]
    fn evaluate_inline_profile_without_connecting() {
        assert!(openvpn_connect::capabilities().external_tun);
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let profile=format!("client\ndev tun\nproto udp\nremote vpn.example.org 1194\nauth-user-pass\nremote-cert-tls server\n<ca>\n{}</ca>\n",ca.cert.pem());
        let (session, eval) = Session::prepare(profile, Arc::new(Host)).unwrap();
        assert_eq!(eval.remote_host, "vpn.example.org");
        assert!(!eval.autologin);
        let mut packet = [0; 20];
        packet[0] = 0x45;
        assert!(matches!(
            session.send(&packet),
            Err(openvpn_connect::Error::SessionClosed)
        ));
    }
}
