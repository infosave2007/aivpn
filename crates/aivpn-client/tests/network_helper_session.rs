#![cfg(target_os = "linux")]

use aivpn_client::network_session::{Reply, Request};
use aivpn_desktop_agent::unix::LocalStream;
use std::{
    io::{BufRead, BufReader},
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

fn exchange(
    channel: &mut LocalStream,
    request: Request,
    descriptors: &[std::os::fd::BorrowedFd<'_>],
) -> (Reply, Vec<OwnedFd>) {
    channel
        .send(&serde_json::to_vec(&request).unwrap(), descriptors)
        .unwrap();
    let frame = channel.receive(Some(Duration::from_secs(5))).unwrap();
    (
        serde_json::from_slice(&frame.payload).unwrap(),
        frame.descriptors,
    )
}

/// Запускается только внутри отдельной VM с собственным сетевым пространством.
#[test]
#[ignore]
fn same_image_helper_transfers_tun_marks_sockets_and_cleans_up() {
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert!(Path::new("/lab/.app-routing-guest").is_file());
    let image = std::env::var_os("AIVPN_TEST_IMAGE")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_aivpn-client").into());
    let mut child = Command::new(image)
        .args(["__network-helper", "--tun-session"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut path = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut path)
        .unwrap();
    let mut channel = LocalStream::new(UnixStream::connect(path.trim()).unwrap());
    assert_eq!(channel.peer_credentials().unwrap().pid.get(), child.id());
    assert_eq!(channel.peer_credentials().unwrap().uid, 0);
    let network = aivpn_common::network_config::ClientNetworkConfig::from_legacy_address(
        std::net::Ipv4Addr::from(u32::from(aivpn_common::network_config::LEGACY_SERVER_VPN_IP) + 1),
    );
    let (reply, mut fds) = exchange(
        &mut channel,
        Request::Create {
            name: "unified0".into(),
            network: network.clone(),
        },
        &[],
    );
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(fds.len(), 1);
    let tun = fds.pop().unwrap();
    let (reply, _) = exchange(&mut channel, Request::Configure {}, &[]);
    assert!(reply.error.is_none(), "{:?}", reply.error);
    let output = Command::new("ip")
        .args(["-j", "addr", "show", "dev", "unified0"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains(&network.client_ip.to_string()));
    // Чужое устройство не присоединяется даже при верном имени сеанса.
    assert!(exchange(
        &mut channel,
        Request::Create {
            name: "unified0".into(),
            network
        },
        &[]
    )
    .0
    .error
    .is_some());
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    assert!(exchange(
        &mut channel,
        Request::MarkSocket { mark: 0x1234 },
        &[socket.as_fd()]
    )
    .0
    .error
    .is_none());
    let mut mark = 0u32;
    let mut length = std::mem::size_of_val(&mark) as libc::socklen_t;
    assert_eq!(
        unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mut mark as *mut u32).cast(),
                &mut length,
            )
        },
        0
    );
    assert_eq!(mark, 0x1234);
    assert!(exchange(
        &mut channel,
        Request::MarkSocket { mark: 1 },
        &[tun.as_fd()]
    )
    .0
    .error
    .is_some());
    // Весь batch отклоняется до первого изменения, а канал остается пригодным.
    assert!(exchange(
        &mut channel,
        Request::Ip {
            batch: "mtu\tlink_mtu\tunified0\t1300\ninvalid\texec\tsh".into()
        },
        &[]
    )
    .0
    .error
    .is_some());
    let mtu = std::fs::read_to_string("/sys/class/net/unified0/mtu").unwrap();
    assert_ne!(mtu.trim(), "1300");
    assert!(exchange(
        &mut channel,
        Request::Ip {
            batch: "mtu\tlink_mtu\tunified0\t1300".into()
        },
        &[]
    )
    .0
    .error
    .is_none());
    assert_eq!(
        std::fs::read_to_string("/sys/class/net/unified0/mtu")
            .unwrap()
            .trim(),
        "1300"
    );
    assert!(exchange(&mut channel, Request::Release {}, &[])
        .0
        .error
        .is_none());
    drop(tun);
    assert!(!Path::new("/sys/class/net/unified0").exists());
    let _ = exchange(&mut channel, Request::Stop {}, &[]);
    assert!(child.wait().unwrap().success());
    assert!(!Path::new(path.trim()).exists());
}
