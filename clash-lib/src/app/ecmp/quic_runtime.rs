//! Quinn keeps an Arc to the runtime in both endpoint and connection drivers.
//! Pin the reservation until their socket owners are gone, including on abort.
//! This avoids a per-packet socket wrapper or a task waiting on wait_idle().
use std::{io, net::UdpSocket, pin::Pin, sync::Arc, time::Instant};

use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, TokioRuntime};

use super::port_guard::DriverPort;

#[derive(Debug)]
pub(crate) struct PortRuntime {
    _port: Option<DriverPort>,
}

pub(crate) struct QuicSocket {
    pub socket: UdpSocket,
    pub runtime: Arc<PortRuntime>,
}

impl QuicSocket {
    pub(super) fn new(socket: UdpSocket, port: Option<DriverPort>) -> Self {
        Self { socket, runtime: Arc::new(PortRuntime { _port: port }) }
    }
}

impl From<UdpSocket> for QuicSocket {
    fn from(socket: UdpSocket) -> Self {
        Self::new(socket, None)
    }
}

impl Runtime for PortRuntime {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
        TokioRuntime.new_timer(at)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        TokioRuntime.spawn(future);
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        TokioRuntime.wrap_udp_socket(socket)
    }

    fn now(&self) -> Instant {
        TokioRuntime.now()
    }
}

#[cfg(feature = "shadowquic")]
mod jls {
    use std::{io, net::UdpSocket, pin::Pin, time::Instant};

    use quinn_jls::{AsyncTimer, AsyncUdpSocket, Runtime, TokioRuntime};

    use super::PortRuntime;

    impl Runtime for PortRuntime {
        fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
            TokioRuntime.new_timer(at)
        }

        fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
            TokioRuntime.spawn(future);
        }

        fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Box<dyn AsyncUdpSocket>> {
            TokioRuntime.wrap_udp_socket(socket)
        }

        fn now(&self) -> Instant {
            TokioRuntime.now()
        }
    }
}
