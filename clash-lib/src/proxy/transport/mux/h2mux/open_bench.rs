//! Local comparison of admission latency and completed short streams per second.
use parking_lot::Mutex;
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use h2::server::Builder;
use http::Response;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};

use super::H2MuxPool;
use crate::{
    proxy::{AnyStream, transport::mux::MuxOption},
    session::SocksAddr,
};

type ServerHandles = Arc<Mutex<Vec<JoinHandle<io::Result<()>>>>>;

fn spawn_carrier_server(
    mut server: tokio::io::DuplexStream,
) -> JoinHandle<io::Result<()>> {
    tokio::spawn(async move {
        let header = server.read_u16().await?;
        if header != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected h2mux header: {header}"),
            ));
        }
        let mut conn = Builder::new()
            .max_concurrent_streams(64)
            .handshake::<_, Bytes>(server)
            .await
            .map_err(io::Error::other)?;
        let mut handlers = JoinSet::new();
        while let Some(next) = conn.accept().await {
            // Reclaim finished stream handlers eagerly so long-running warm
            // benchmarks do not accumulate completed results in memory.
            while let Some(res) = handlers.try_join_next() {
                res.map_err(io::Error::other)??;
            }
            let (request, mut respond) = next.map_err(io::Error::other)?;
            handlers.spawn(async move {
                let mut body = request.into_body();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.map_err(io::Error::other)?;
                    body.flow_control()
                        .release_capacity(chunk.len())
                        .map_err(io::Error::other)?;
                }
                let mut send = respond
                    .send_response(Response::new(()), false)
                    .map_err(io::Error::other)?;
                send.send_data(Bytes::from_static(&[0, b'x']), true)
                    .map_err(io::Error::other)?;
                Ok::<(), io::Error>(())
            });
        }
        while let Some(res) = handlers.join_next().await {
            res.map_err(io::Error::other)??;
        }
        Ok(())
    })
}

fn tracked_carrier(server_tasks: &ServerHandles) -> io::Result<AnyStream> {
    let (client, server) = duplex(256 * 1024);
    server_tasks.lock().push(spawn_carrier_server(server));
    Ok(AnyStream::new(client))
}

async fn drain_servers(server_tasks: &ServerHandles, expected: usize) {
    let handles = std::mem::take(&mut *server_tasks.lock());
    assert_eq!(handles.len(), expected);
    for handle in handles {
        handle.await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement only, run with --ignored --nocapture"]
async fn measure_h2mux_open() {
    timeout(Duration::from_secs(90), async {
        let pool = H2MuxPool::new(MuxOption {
            max_connections: 1,
            ..Default::default()
        });
        let server_tasks: ServerHandles = Arc::new(Mutex::new(Vec::new()));
        for concurrency in [1, 64] {
            for round in 0..4 {
                let started = Instant::now();
                let mut tasks = JoinSet::new();
                for _ in 0..concurrency {
                    let pool = pool.clone();
                    let server_tasks = server_tasks.clone();
                    tasks.spawn(async move {
                        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
                        let mut times = Vec::new();
                        for _ in 0..(4096 / concurrency) {
                            let now = Instant::now();
                            let mut stream = pool
                                .open_stream(&dst, false, || {
                                    let server_tasks = server_tasks.clone();
                                    async move { tracked_carrier(&server_tasks) }
                                })
                                .await
                                .unwrap();
                            times.push(now.elapsed());
                            stream.shutdown().await.unwrap();
                            let mut data = [0];
                            stream.read_exact(&mut data).await.unwrap();
                            assert_eq!(data, [b'x']);
                        }
                        times
                    });
                }
                let mut samples = Vec::new();
                while let Some(result) = tasks.join_next().await {
                    samples.extend(result.unwrap());
                }
                let rate = samples.len() as f64 / started.elapsed().as_secs_f64();
                samples.sort_unstable();
                if round > 0 {
                    println!(
                        "tasks={concurrency} p50={:?} p99={:?} streams/s={rate:.0}",
                        samples[samples.len() / 2],
                        samples[samples.len() * 99 / 100]
                    );
                }
            }
        }

        pool.close_idle_connections();
        drop(pool);
        drain_servers(&server_tasks, 1).await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement only, run with --ignored --nocapture"]
async fn measure_h2mux_cold_start_concurrent() {
    timeout(Duration::from_secs(30), async {
        let pool = H2MuxPool::new(MuxOption {
            max_connections: 4,
            min_streams: 4,
            max_streams: 64,
            ..Default::default()
        });
        let dials = Arc::new(AtomicUsize::new(0));
        let server_tasks: ServerHandles = Arc::new(Mutex::new(Vec::new()));

        // Phase 1: sample cold-start stream open latency only.
        let started = Instant::now();
        let mut tasks = JoinSet::new();
        for _ in 0..16 {
            let pool = pool.clone();
            let dials = dials.clone();
            let server_tasks = server_tasks.clone();
            tasks.spawn(async move {
                let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
                let t0 = Instant::now();
                let stream = pool
                    .open_stream(&dst, false, || {
                        let dials = dials.clone();
                        let server_tasks = server_tasks.clone();
                        async move {
                            dials.fetch_add(1, Ordering::SeqCst);
                            sleep(Duration::from_millis(100)).await;
                            tracked_carrier(&server_tasks)
                        }
                    })
                    .await
                    .unwrap();
                (t0.elapsed(), stream)
            });
        }

        let mut latencies = Vec::with_capacity(16);
        let mut streams = Vec::with_capacity(16);
        while let Some(res) = tasks.join_next().await {
            let (elapsed, stream) = res.unwrap();
            latencies.push(elapsed);
            streams.push(stream);
        }
        let open_total = started.elapsed();
        latencies.sort_unstable();
        println!(
            "cold_start_16 dials={} total={:?} p50={:?} p99={:?}",
            dials.load(Ordering::SeqCst),
            open_total,
            latencies[latencies.len() / 2],
            latencies[latencies.len() - 1],
        );

        // Phase 2: complete every stream cleanly and verify all server tasks exit without error.
        let mut drain_tasks = JoinSet::new();
        for mut stream in streams {
            drain_tasks.spawn(async move {
                stream.shutdown().await?;
                let mut data = [0];
                stream.read_exact(&mut data).await?;
                assert_eq!(data, [b'x']);
                Ok::<(), io::Error>(())
            });
        }
        while let Some(res) = drain_tasks.join_next().await {
            res.unwrap().unwrap();
        }

        pool.close_idle_connections();
        drop(pool);
        drain_servers(&server_tasks, 4).await;
    })
    .await
    .unwrap();
}
