use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use quinn_proto::congestion::{
    Controller, ControllerFactory, ControllerMetrics,
};

#[cfg(test)]
const INITIAL_PACKET_SIZE_IPV4: u16 = 1252;
const INITIAL_RTT: Duration = Duration::from_millis(333);

/// Brutal 拥塞控制配置工厂（对齐 honk 与 quinn ControllerFactory 范式）
#[derive(Debug, Clone)]
pub struct BrutalConfig {
    /// 目标发送速率（字节/秒）
    bytes_per_second: u64,
}

impl BrutalConfig {
    pub fn new(bytes_per_second: u64) -> Self {
        Self { bytes_per_second }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(
        self: Arc<Self>,
        _now: Instant,
        current_mtu: u16,
    ) -> Box<dyn Controller> {
        Box::new(Brutal::with_mtu(self.bytes_per_second, current_mtu))
    }
}

/// Brutal 恒定速率发送端（完全无锁实现）
///
/// quinn 的令牌桶 Pacer 以 `window / RTT` 速率补充令牌。
/// 通过将拥塞窗口设置为 `rate × RTT`（即 BDP），并显式在 `metrics().pacing_rate` 中报告目标速率，
/// 即可让 quinn 内置的 Pacer 以恒定速率平滑发包，且在发生网络丢包或拥塞事件时不降速。
pub struct Brutal {
    /// 目标发送速率（字节/秒）
    rate: u64,
    /// 最新平滑 RTT 估计（初始使用 RFC 9002 规范的 333ms）
    rtt: Duration,
    /// 最大报文大小（MTU）
    mtu: u16,
    /// 缓存用于计算 `cached_window` 的 RTT（微秒），避免单次 ACK 帧多次调用 `on_ack` 时重复除法
    cached_rtt_us: u128,
    /// 缓存的拥塞窗口
    cached_window: u64,
    #[cfg(test)]
    recalc_count: usize,
}

impl Brutal {
    fn with_mtu(rate: u64, mtu: u16) -> Self {
        let cached_rtt_us = INITIAL_RTT.as_micros();
        let cached_window = Self::calc_window(rate, cached_rtt_us, mtu);
        Self {
            rate,
            rtt: INITIAL_RTT,
            mtu,
            cached_rtt_us,
            cached_window,
            #[cfg(test)]
            recalc_count: 1,
        }
    }

    /// 构造 Brutal 控制器，`rate_bytes_per_sec` 为字节/秒
    #[cfg(test)]
    pub fn new(rate_bytes_per_sec: u64) -> Self {
        Self::with_mtu(rate_bytes_per_sec, INITIAL_PACKET_SIZE_IPV4)
    }

    #[inline]
    fn calc_bdp(rate: u64, rtt_us: u128) -> u64 {
        (u128::from(rate).saturating_mul(rtt_us) / 1_000_000)
            .min(u128::from(u64::MAX)) as u64
    }

    #[inline]
    fn calc_window(rate: u64, rtt_us: u128, mtu: u16) -> u64 {
        Self::calc_bdp(rate, rtt_us).max(10 * u64::from(mtu))
    }

    #[inline]
    fn update_rtt(&mut self, new_rtt: Duration) {
        self.rtt = new_rtt;
        let rtt_us = new_rtt.as_micros();
        if rtt_us != self.cached_rtt_us {
            self.cached_rtt_us = rtt_us;
            self.cached_window = Self::calc_window(self.rate, rtt_us, self.mtu);
            #[cfg(test)]
            {
                self.recalc_count += 1;
            }
        }
    }

    /// 带宽时延积（Bandwidth-Delay Product），以微秒精度计算避免溢出与精度丢失
    #[cfg(test)]
    pub fn bdp(&self) -> u64 {
        Self::calc_bdp(self.rate, self.rtt.as_micros())
    }
}

impl Controller for Brutal {
    fn initial_window(&self) -> u64 {
        10 * u64::from(self.mtu)
    }

    fn window(&self) -> u64 {
        self.cached_window
    }

    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.update_rtt(rtt.get());
    }

    /// Brutal 核心语义：忽略网络拥塞和丢包事件，不降低发送速率
    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        if new_mtu != self.mtu {
            self.mtu = new_mtu;
            self.cached_window =
                Self::calc_window(self.rate, self.cached_rtt_us, new_mtu);
            #[cfg(test)]
            {
                self.recalc_count += 1;
            }
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.rate.saturating_mul(8));
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Brutal {
            rate: self.rate,
            rtt: self.rtt,
            mtu: self.mtu,
            cached_rtt_us: self.cached_rtt_us,
            cached_window: self.cached_window,
            #[cfg(test)]
            recalc_count: self.recalc_count,
        })
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_brutal_bdp_calculation() {
        // 100 Mbps = 12,500,000 Bytes/s
        let rate = 12_500_000;
        let mut brutal = Brutal::new(rate);

        // 初始 RTT = 333ms
        // BDP = 12_500_000 * 0.333 = 4_162_500
        assert_eq!(brutal.bdp(), 4_162_500);
        assert_eq!(brutal.window(), 4_162_500);

        // 设置 RTT 为 50ms = 50,000us
        // BDP = 12_500_000 * 0.05 = 625_000
        brutal.update_rtt(Duration::from_millis(50));
        assert_eq!(brutal.bdp(), 625_000);
        assert_eq!(brutal.window(), 625_000);

        // 极低 RTT (如 500us) 时，窗口保底为 initial_window (10 * 1252 = 12520)
        brutal.update_rtt(Duration::from_micros(500));
        assert_eq!(brutal.bdp(), 6250);
        assert_eq!(brutal.window(), 12520);
    }

    #[test]
    fn test_brutal_window_cache_updates_and_saturation() {
        let rate = 12_500_000;
        let mut brutal = Brutal::new(rate);
        let initial = brutal.window();
        assert_eq!(brutal.recalc_count, 1);

        // Sub-microsecond RTT change keeps the same cached microsecond value and skips recalculation.
        brutal.update_rtt(INITIAL_RTT + Duration::from_nanos(400));
        assert_eq!(brutal.cached_rtt_us, INITIAL_RTT.as_micros());
        assert_eq!(brutal.window(), initial);
        assert_eq!(brutal.recalc_count, 1);

        // Same MTU skips recalculation.
        brutal.on_mtu_update(INITIAL_PACKET_SIZE_IPV4);
        assert_eq!(brutal.recalc_count, 1);

        // Low RTT clamps to initial_window, and MTU update refreshes cached_window.
        brutal.update_rtt(Duration::from_micros(500));
        assert_eq!(brutal.window(), 12_520);
        assert_eq!(brutal.recalc_count, 2);
        brutal.on_mtu_update(1400);
        assert_eq!(brutal.window(), 14_000);
        assert_eq!(brutal.recalc_count, 3);

        // Cloning preserves cached window.
        let cloned = brutal.clone_box();
        assert_eq!(cloned.window(), 14_000);

        // Extreme rate saturates at u64::MAX cleanly.
        let mut huge = Brutal::new(u64::MAX);
        huge.update_rtt(Duration::from_secs(10));
        assert_eq!(huge.bdp(), u64::MAX);
        assert_eq!(huge.window(), u64::MAX);
    }

    #[tokio::test]
    async fn test_brutal_on_ack_updates_window_over_real_quic() {
        use quinn::{ClientConfig, Endpoint, ServerConfig};
        use quinn_proto::{RttEstimator, TransportConfig};
        use rcgen::{CertifiedKey, generate_simple_self_signed};
        use rustls::RootCertStore;
        use std::any::Any;
        use tokio::sync::mpsc;

        struct AckWindow {
            rtt: Duration,
            actual: u64,
            expected: u64,
        }

        struct ObservedFactory {
            inner: Arc<BrutalConfig>,
            samples: mpsc::Sender<AckWindow>,
        }

        struct ObservedController {
            inner: Box<dyn Controller>,
            rate: u64,
            samples: mpsc::Sender<AckWindow>,
        }

        impl ControllerFactory for ObservedFactory {
            fn build(
                self: Arc<Self>,
                now: Instant,
                current_mtu: u16,
            ) -> Box<dyn Controller> {
                Box::new(ObservedController {
                    inner: self.inner.clone().build(now, current_mtu),
                    rate: self.inner.bytes_per_second,
                    samples: self.samples.clone(),
                })
            }
        }

        impl Controller for ObservedController {
            fn initial_window(&self) -> u64 {
                self.inner.initial_window()
            }

            fn window(&self) -> u64 {
                self.inner.window()
            }

            fn on_ack(
                &mut self,
                now: Instant,
                sent: Instant,
                bytes: u64,
                app_limited: bool,
                rtt: &RttEstimator,
            ) {
                self.inner.on_ack(now, sent, bytes, app_limited, rtt);
                let rtt = rtt.get();
                let rtt_us = rtt.as_micros();
                if rtt_us != INITIAL_RTT.as_micros() {
                    let expected = Brutal::calc_bdp(self.rate, rtt_us)
                        .max(self.inner.initial_window());
                    let _ = self.samples.try_send(AckWindow {
                        rtt,
                        actual: self.inner.window(),
                        expected,
                    });
                }
            }

            fn on_congestion_event(
                &mut self,
                now: Instant,
                sent: Instant,
                is_persistent_congestion: bool,
                lost_bytes: u64,
            ) {
                self.inner.on_congestion_event(
                    now,
                    sent,
                    is_persistent_congestion,
                    lost_bytes,
                );
            }

            fn on_mtu_update(&mut self, new_mtu: u16) {
                self.inner.on_mtu_update(new_mtu);
            }

            fn metrics(&self) -> ControllerMetrics {
                self.inner.metrics()
            }

            fn clone_box(&self) -> Box<dyn Controller> {
                Box::new(ObservedController {
                    inner: self.inner.clone_box(),
                    rate: self.rate,
                    samples: self.samples.clone(),
                })
            }

            fn into_any(self: Box<Self>) -> Box<dyn Any> {
                self
            }
        }

        crate::setup_default_crypto_provider();
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let server_config = ServerConfig::with_single_cert(
            vec![cert.der().clone()],
            signing_key.into(),
        )
        .unwrap();
        let server =
            Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let mut client_config =
            ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();

        let (samples, mut observed) = mpsc::channel(1);

        let mut transport = TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(ObservedFactory {
            inner: Arc::new(BrutalConfig::new(12_500_000)),
            samples,
        }));
        client_config.transport_config(Arc::new(transport));

        let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(client_config);

        let connecting =
            client.connect(server.local_addr().unwrap(), "localhost").unwrap();
        let (conn, peer) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(connecting, async {
                server.accept().await.unwrap().await.unwrap()
            })
        })
        .await
        .unwrap();
        let conn = conn.unwrap();

        let (mut tx, _rx) = conn.open_bi().await.unwrap();
        tx.write_all(b"brutal-ack-trigger").await.unwrap();
        tx.finish().unwrap();
        let (_peer_tx, mut peer_rx) = peer.accept_bi().await.unwrap();
        let received = peer_rx.read_to_end(1024).await.unwrap();
        assert_eq!(received, b"brutal-ack-trigger");

        let sample = tokio::time::timeout(Duration::from_secs(2), observed.recv())
            .await
            .expect("expected an ACK with an RTT different from the initial RTT")
            .expect("ACK observer closed");
        assert_eq!(
            sample.actual, sample.expected,
            "wrong Brutal window for ACK RTT {:?}", sample.rtt
        );

        conn.close(0u32.into(), b"done");
        peer.close(0u32.into(), b"done");
    }

    #[test]
    fn test_brutal_metrics() {
        let rate = 12_500_000; // 100 Mbps in Bytes/s
        let brutal = Brutal::new(rate);
        let metrics = brutal.metrics();

        assert_eq!(metrics.congestion_window, brutal.window());
        // 目标 pacing_rate 必须为 100,000,000 bps
        assert_eq!(metrics.pacing_rate, Some(100_000_000));
    }

    #[test]
    fn test_brutal_congestion_event_ignored() {
        let rate = 12_500_000;
        let mut brutal = Brutal::new(rate);
        let win_before = brutal.window();

        // 模拟丢包拥塞事件，窗口不得减小
        brutal.on_congestion_event(Instant::now(), Instant::now(), false, 65535);
        assert_eq!(brutal.window(), win_before);
    }

    #[test]
    fn test_brutal_config_factory() {
        let config = Arc::new(BrutalConfig::new(12_500_000));
        let controller = config.build(Instant::now(), 1400);

        assert_eq!(controller.initial_window(), 14000);
        let metrics = controller.metrics();
        assert_eq!(metrics.pacing_rate, Some(100_000_000));
    }
}

