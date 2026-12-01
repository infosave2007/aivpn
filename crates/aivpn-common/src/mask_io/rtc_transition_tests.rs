use super::*;
use crate::mask::preset_masks;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

async fn udp_client(mask: &MaskProfile) -> (UdpSocket, Arc<dyn DatagramTransport>) {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = peer.local_addr().unwrap();
    let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    peer.connect(udp.local_addr().unwrap()).await.unwrap();
    udp.connect(address).await.unwrap();
    let transport = client(
        crate::transport::udp_transport(udp),
        mask,
        address,
        "localhost".into(),
    )
    .unwrap();
    (peer, transport)
}

async fn connect_rtc(
    peer: &UdpSocket,
    client: &dyn DatagramTransport,
    mask: &MaskProfile,
) -> RtcMask {
    let address = peer.local_addr().unwrap();
    let mut server = RtcMask::for_mask(
        mask,
        true,
        address,
        client.local_addr().unwrap(),
        address,
        Instant::now(),
    )
    .unwrap();
    let offer = client.mask_state_offer(mask).await.unwrap().unwrap();
    server.negotiate(&offer.parameters, Instant::now()).unwrap();
    client
        .accept_mask_state(&MaskState {
            answer: true,
            parameters: server.parameters(),
            ..offer
        })
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        let mut buffer = [0; 1500];
        loop {
            while let Ok(n) = peer.try_recv(&mut buffer) {
                server.receive(&buffer[..n], Instant::now()).unwrap();
            }
            let output = server.poll(Instant::now()).unwrap();
            for bytes in output.wire {
                peer.send(&bytes).await.unwrap();
            }
            if output.connected && client.mask_data_ready() {
                break;
            }
            sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    server
}

async fn media_frame(server: &mut RtcMask, payload: &[u8]) -> Vec<u8> {
    server.send(payload, Instant::now()).unwrap();
    timeout(Duration::from_secs(1), async {
        loop {
            for bytes in server.poll(Instant::now()).unwrap().wire {
                let inner = if bytes.starts_with(&[0x40, 0]) {
                    &bytes[4..]
                } else {
                    &bytes[..]
                };
                if inner[0] >> 6 == 2 && !(192..=223).contains(&inner[1]) {
                    return bytes;
                }
            }
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap()
}

async fn next_payload(client: &dyn DatagramTransport) -> Vec<u8> {
    let mut buffer = vec![0; 1500];
    let n = timeout(Duration::from_secs(1), client.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    buffer.truncate(n);
    buffer
}

#[tokio::test]
async fn late_rtc_media_is_still_delivered_after_switch_to_quic() {
    for id in [
        "webrtc_yandex_telemost_v1",
        "webrtc_sberjazz_v1",
        "whatsapp_voip_v1",
    ] {
        let mask = preset_masks::by_id(id).unwrap();
        let (peer, client) = udp_client(&mask).await;
        let mut server = connect_rtc(&peer, client.as_ref(), &mask).await;
        let control = media_frame(&mut server, b"before switch").await;
        peer.send(&control).await.unwrap();
        assert_eq!(next_payload(client.as_ref()).await, b"before switch");

        let late = media_frame(&mut server, b"before switch but delivered later").await;
        client.set_mask_profile(&preset_masks::quic_https_v2());
        client.send(b"starting QUIC").await.unwrap();

        // Повторная доставка одного кадра не должна передать его приложению дважды.
        peer.send(&late).await.unwrap();
        peer.send(&late).await.unwrap();
        assert_eq!(
            next_payload(client.as_ref()).await,
            b"before switch but delivered later",
            "{id}"
        );
        assert!(
            timeout(Duration::from_millis(40), client.recv(&mut [0; 1500]))
                .await
                .is_err(),
            "{id}"
        );
        client.close().await.unwrap();
    }
}

#[tokio::test]
async fn two_rtc_changes_keep_only_the_last_established_receiver_for_late_media() {
    let a = preset_masks::webrtc_yandex_telemost_v1();
    let b = preset_masks::webrtc_sberjazz_v1();
    let c = preset_masks::by_id("whatsapp_voip_v1").unwrap();
    let (peer, client) = udp_client(&a).await;
    let mut first = connect_rtc(&peer, client.as_ref(), &a).await;
    let late_a = media_frame(&mut first, b"first in flight").await;
    let displaced_a = media_frame(&mut first, b"two generations ago").await;

    client.set_mask_profile(&b);
    let mut second = connect_rtc(&peer, client.as_ref(), &b).await;
    let late_b = media_frame(&mut second, b"second in flight").await;
    let expired_b = media_frame(&mut second, b"past grace").await;
    peer.send(&late_a).await.unwrap();
    assert_eq!(next_payload(client.as_ref()).await, b"first in flight");

    client.set_mask_profile(&c);
    let mut third = connect_rtc(&peer, client.as_ref(), &c).await;
    // Отложенная команда прежнего профиля не должна заменить новый декодер.
    assert!(client.mask_state_offer(&b).await.unwrap().is_none());
    peer.send(&displaced_a).await.unwrap();
    peer.send(&late_b).await.unwrap();
    assert_eq!(next_payload(client.as_ref()).await, b"second in flight");
    let current = media_frame(&mut third, b"current media").await;
    peer.send(&current).await.unwrap();
    assert_eq!(next_payload(client.as_ref()).await, b"current media");

    sleep(crate::mask_transition::RECEIVE_GRACE + Duration::from_millis(20)).await;
    peer.send(&expired_b).await.unwrap();
    let current = media_frame(&mut third, b"current media after grace").await;
    peer.send(&current).await.unwrap();
    assert_eq!(
        next_payload(client.as_ref()).await,
        b"current media after grace"
    );
    client.close().await.unwrap();
}
