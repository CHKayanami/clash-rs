#[cfg(any(target_os = "macos", target_os = "linux"))]
mod macos {
    //! To test this example, you can run the following commands:
    //! ```bash
    //! cargo run --example with_tun_rs
    //! ```
    //! TCP with curl:
    //! ```bash
    //! curl -v 1.1.1.1
    //! curl -6 -v '[2606:4700:4700::1111]'
    //! ```
    //! UDP with dig:
    //! ```bash
    //! dig google.com @1.1.1.1
    //! dig -6 google.com @2606:4700:4700::1111
    //! ```
    //! This example demonstrates how to use the `clash_netstack` library with
    //! a TUN device created using `tun_rs`. It sets up a basic network
    //! stack that can handle TCP and UDP traffic through the TUN interface.
    use std::{ffi::CString, future::poll_fn, io, net::SocketAddr, sync::Arc, task::Poll};

    use bytes::Bytes;
    use clash_netstack::{Packet, TcpDriver, UdpDevice, UdpPacket, parse_udp_packet};
    use futures::StreamExt;
    use log::{debug, error, trace, warn};
    use tokio::net::{TcpSocket, TcpStream};
    use tun_rs::DeviceBuilder;

    type Runner = futures::future::BoxFuture<'static, std::io::Result<()>>;

    static OUTBOUND_INTERFACE: &str = "eth0"; // Change this to your actual outbound interface name

    fn get_interface_index(iface: &str) -> u32 {
        unsafe {
            let c_string = CString::new(iface).expect("Failed to create CString");
            libc::if_nametoindex(c_string.as_ptr())
        }
    }

    async fn new_tcp_stream(
        addr: SocketAddr,
        iface: &str,
    ) -> std::io::Result<TcpStream> {
        let socket = socket2::Socket::new(
            if addr.is_ipv4() {
                socket2::Domain::IPV4
            } else {
                socket2::Domain::IPV6
            },
            socket2::Type::STREAM,
            None,
        )?;
        let iface_index = get_interface_index(iface);
        assert_ne!(iface_index, 0, "interface index must not be zero");
        if addr.is_ipv4() {
            socket.bind_device_by_index_v4(iface_index.try_into().ok())?;
        } else {
            socket.bind_device_by_index_v6(iface_index.try_into().ok())?;
        }
        socket.set_keepalive(true)?;
        socket.set_tcp_nodelay(true)?;
        socket.set_nonblocking(true)?;

        let stream = TcpSocket::from_std_stream(socket.into())
            .connect(addr)
            .await?;

        Ok(stream)
    }

    async fn new_udp_packet(iface: &str) -> std::io::Result<tokio::net::UdpSocket> {
        let socket =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)?;
        socket.set_only_v6(false)?;
        let iface_index = get_interface_index(iface);
        assert_ne!(iface_index, 0, "interface index must not be zero");
        socket.bind_device_by_index_v6(iface_index.try_into().ok())?;
        socket.set_nonblocking(true)?;

        tokio::net::UdpSocket::from_std(socket.into())
    }

    async fn handle_inbound_stream(mut stream: clash_netstack::TcpStream) {
        let start = std::time::Instant::now();
        let mut remote_stream =
            new_tcp_stream(stream.remote_addr(), OUTBOUND_INTERFACE)
                .await
                .expect("Failed to connect to remote stream");

        trace!(
            "Connected to remote {} in {} ms",
            stream.remote_addr(),
            start.elapsed().as_millis()
        );
        match tokio::io::copy_bidirectional(&mut stream, &mut remote_stream).await {
            Ok(_) => {}
            Err(e) => {
                error!("Error in bidirectional copy: {}", e);
            }
        }
    }

    async fn handle_inbound_datagram(socket: clash_netstack::UdpSocket) {
        let (mut r, w) = socket.split();
        while let Some(packet) = r.recv().await {
            debug!("received UDP packet from tun inbound {packet:?}");

            let u = Arc::new(new_udp_packet(OUTBOUND_INTERFACE).await.unwrap());
            let uc = u.clone();
            let mut w = w.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1500];
                while let Ok((n, peer)) = uc.recv_from(&mut buf).await {
                    debug!(
                        "received UDP packet from remote reply {n} bytes from \
                         {peer}"
                    );
                    w.send(clash_netstack::UdpPacket {
                        data: clash_netstack::Packet::new(buf[..n].to_vec()),
                        local_addr: peer,
                        remote_addr: packet.local_addr,
                    })
                    .await
                    .expect("Failed to send UDP packet");
                }
            });

            if let Err(e) = u.send_to(packet.data(), packet.remote_addr).await {
                error!("failed to send UDP packet: {}", e);
            } else {
                debug!("forwarding UDP packet to remote {}", packet.remote_addr);
            }
        }
    }

    fn add_test_routes(tun_name: &str) {
        #[cfg(target_os = "macos")]
        {
            // This function is used to add test routes for the TUN device.
            // The actual implementation will depend on your system and requirements.
            // For example, you might use `route` command on Unix-like systems.
            // Here we assume the route is already added in the example description.
            let output = std::process::Command::new("route")
                .arg("add")
                .arg("-host")
                .arg("10.0.0.11")
                .arg("-interface")
                .arg(tun_name)
                .output()
                .expect("must add route for");
            if !output.status.success() {
                error!(
                    "Failed to add route for {}: {}",
                    tun_name,
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            warn!(
                "output of route add: {}",
                String::from_utf8_lossy(&output.stdout)
            );

            let output = std::process::Command::new("route")
                .arg("add")
                .arg("-inet6")
                .arg("-host")
                .arg("2606:4700:4700::1111")
                .arg("-interface")
                .arg(tun_name)
                .output()
                .expect("must add route for");
            if !output.status.success() {
                error!(
                    "Failed to add IPv6 route for {}: {}",
                    tun_name,
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            warn!(
                "output of IPv6 route add: {}",
                String::from_utf8_lossy(&output.stdout)
            );
        }

        #[cfg(target_os = "linux")]
        {
            // For Linux, you might use `ip` command to add routes.
            let output = std::process::Command::new("ip")
                .arg("route")
                .arg("add")
                .arg("10.0.0.11/32")
                .arg("dev")
                .arg(tun_name)
                .output()
                .expect("must add route for");
            if !output.status.success() {
                error!(
                    "Failed to add route for {}: {}",
                    tun_name,
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            warn!(
                "output of route add: {}",
                String::from_utf8_lossy(&output.stdout)
            );

            let output = std::process::Command::new("ip")
                .arg("route")
                .arg("add")
                .arg("2606:4700:4700::1111/128")
                .arg("dev")
                .arg(tun_name)
                .output()
                .expect("must add route for");
            if !output.status.success() {
                error!(
                    "Failed to add IPv6 route for {}: {}",
                    tun_name,
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            warn!(
                "output of IPv6 route add: {}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
    }

    pub(super) async fn main() {
        let gateway_v4: ipnet::Ipv4Net = "198.19.0.1/24".parse().unwrap();
        let gateway_v6: ipnet::Ipv6Net = "fc00:fac::1/64".parse().unwrap();
        let tun_name = "utun1989";
        let tun_builder = DeviceBuilder::new()
            .name(tun_name)
            .mtu(
                1500, // Default MTU for TUN devices
            )
            .ipv4(gateway_v4.addr(), gateway_v4.netmask(), None)
            .ipv6(gateway_v6.addr(), gateway_v6.netmask());

        #[cfg(target_os = "macos")]
        let tun_builder = tun_builder.associate_route(false);

        let dev = tun_builder.build_async().expect("must create tun device");

        add_test_routes(tun_name);

        let (mut tcp, mut tcp_listener) = TcpDriver::new(1500, 32).unwrap();
        let (mut udp, udp_socket) = UdpDevice::new(1500).unwrap();

        let mut futs: Vec<Runner> = vec![];

        futs.push(Box::pin(async move {
            let mut input = vec![0; 65535];
            let mut pending: Option<Bytes> = None;
            loop {
                tokio::select! {
                    read = dev.recv(&mut input) => {
                        let length = read?;
                        if length == 0 { return Err(io::ErrorKind::UnexpectedEof.into()); }
                        let packet = Packet::new(Bytes::copy_from_slice(&input[..length]));
                        if let Some(packet) = tcp.receive(packet)?
                            && let Some((source, target, payload)) = parse_udp_packet(packet.data()) {
                            udp.send_payloads([UdpPacket::from((
                                packet.into_payload(payload), source, target,
                            ))].into_iter());
                        }
                    }
                    output = poll_fn(|cx| {
                        if pending.is_none() && let Some(packet) = tcp.take_output() {
                            return Poll::Ready(Ok(packet));
                        }
                        match tcp.poll(cx) {
                            Poll::Ready(Ok(())) => cx.waker().wake_by_ref(),
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => {}
                        }
                        if pending.is_none() && let Some(packet) = tcp.take_output() {
                            return Poll::Ready(Ok(packet));
                        }
                        Poll::Pending
                    }) => pending = Some(output?.into_bytes()),
                    output = poll_fn(|cx| udp.poll_output(cx)), if pending.is_none() => {
                        pending = Some(output.ok_or(io::ErrorKind::BrokenPipe)?.into_bytes());
                    }
                    // Keep polling ingress and TCP while the device is backpressured.
                    written = async { dev.send(pending.as_deref().unwrap()).await }, if pending.is_some() => {
                        if written? != pending.take().unwrap().len() {
                            return Err(io::ErrorKind::WriteZero.into());
                        }
                    }
                }
            }
        }));

        futs.push(Box::pin(async move {
            while let Some(stream) = tcp_listener.next().await {
                warn!(
                    "new tun TCP connection: {} -> {}",
                    stream.local_addr(),
                    stream.remote_addr()
                );

                tokio::spawn(handle_inbound_stream(stream));
            }

            Err(std::io::Error::other(
                "tun TCP listener stopped unexpectedly",
            ))
        }));

        futs.push(Box::pin(async move {
            handle_inbound_datagram(udp_socket).await;
            Err(std::io::Error::other(
                "tun UDP listener stopped unexpectedly",
            ))
        }));

        futures::future::select_all(futs)
            .await
            .0
            .map_err(|x| {
                error!("tun error: {}. stopped", x);
                x
            })
            .expect("tun runner should not return error");
    }
}

#[tokio::main]
async fn main() {
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("warn"),
    )
    .format_source_path(true)
    .format_timestamp_micros()
    .init();

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    macos::main().await;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        panic!(
            "This example is only for macOS and Linux with tun_rs. Please run it \
             on macOS or Linux."
        );
    }
}
