// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg(feature = "wireguard")]
use base64::{engine::general_purpose::STANDARD, Engine as _};
use reality_core::wireguard::{Peer, PublicKey, StaticSecret};
use std::time::Duration;
use tokio::{net::UdpSocket, sync::mpsc};
struct Server(std::process::Child, std::path::PathBuf);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_file(&self.1);
    }
}
/// IPv4 with the UDP checksum omitted, addressed to the test peer.
fn udp_packet(port: u16) -> Vec<u8> {
    let mut p = vec![
        0x45, 0, 0, 32, 0, 1, 0, 0, 64, 17, 0, 0, 10, 77, 0, 2, 10, 77, 0, 1, 0x44, 0x44, 0, 0, 0,
        12, 0, 0, 42, 45, 46, 48,
    ];
    p[22..24].copy_from_slice(&port.to_be_bytes());
    let mut sum = p[..20]
        .chunks_exact(2)
        .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32)
        .sum::<u32>();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    p
}
#[tokio::test]
#[ignore = "requires SING_BOX_BIN"]
async fn wireguard_singbox() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ep = UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let key = StaticSecret::from(rand::random::<[u8; 32]>());
    let other = StaticSecret::from(rand::random::<[u8; 32]>());
    let config = serde_json::json!({"endpoints":[{"type":"wireguard","tag":"wg","system":false,"address":["10.77.0.1/24"],"listen_port":ep.port(),"private_key":STANDARD.encode(other.as_bytes()),"peers":[{"public_key":STANDARD.encode(PublicKey::from(&key).as_bytes()),"allowed_ips":["10.77.0.2/32"]}]}],"outbounds":[{"type":"direct","tag":"echo"}],"route":{"rules":[{"inbound":["wg"],"action":"route","outbound":"echo","override_address":"127.0.0.1","override_port":echo.local_addr().unwrap().port()}],"final":"echo"}});
    let path = std::env::temp_dir().join(format!("wg-{}.json", uuid::Uuid::new_v4()));
    std::fs::write(&path, config.to_string()).unwrap();
    let mut server = Server(
        std::process::Command::new(std::env::var_os("SING_BOX_BIN").unwrap())
            .arg("run")
            .arg("-c")
            .arg(&path)
            .spawn()
            .unwrap(),
        path,
    );
    tokio::time::sleep(Duration::from_millis(650)).await;
    assert!(server.0.try_wait().unwrap().is_none());
    let peer = Peer::connect(
        ep,
        key,
        PublicKey::from(&other),
        None,
        None,
        vec!["10.77.0.1".parse().unwrap()],
    )
    .await
    .unwrap();
    let (tx, rx) = mpsc::channel(4);
    let (reply, mut packets) = mpsc::channel(4);
    let task = tokio::spawn(peer.run(rx, reply));
    let p = udp_packet(echo.local_addr().unwrap().port());
    tokio::time::timeout(Duration::from_secs(10), async {
        tx.send(p.clone()).await.unwrap();
        let mut b = [0; 32];
        let (n, addr) = echo.recv_from(&mut b).await.unwrap();
        assert_eq!(&b[..n], &p[28..]);
        echo.send_to(&b[..n], addr).await.unwrap();
        let response = packets.recv().await.unwrap();
        assert_eq!(&response[12..20], &[10, 77, 0, 1, 10, 77, 0, 2]);
        assert_eq!(&response[28..], &p[28..]);
        drop(tx);
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap()
}
