//! Local comparison of admission latency and completed short streams per second.
use std::{io, time::{Duration, Instant}};

use bytes::Bytes;
use h2::server::Builder;
use http::Response;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    task::JoinSet,
    time::timeout,
};

use super::H2MuxPool;
use crate::{
    proxy::{AnyStream, transport::mux::MuxOption},
    session::SocksAddr,
};

async fn carrier() -> io::Result<AnyStream> {
    let (client, mut server) = duplex(256 * 1024);
    tokio::spawn(async move {
        assert_eq!(server.read_u16().await.unwrap(), 2);
        let mut conn = Builder::new().max_concurrent_streams(64)
            .handshake::<_, Bytes>(server).await.unwrap();
        while let Some(Ok((request, mut respond))) = conn.accept().await {
            tokio::spawn(async move {
                let mut body = request.into_body();
                while let Some(chunk) = body.data().await {
                    body.flow_control().release_capacity(chunk.unwrap().len()).unwrap();
                }
                let mut send = respond.send_response(Response::new(()), false).unwrap();
                send.send_data(Bytes::from_static(&[0, b'x']), true).unwrap();
            });
        }
    });
    Ok(AnyStream::new(client))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement only, run with --ignored --nocapture"]
async fn measure_h2mux_open() {
    timeout(Duration::from_secs(90), async {
        let pool = H2MuxPool::new(MuxOption {
            max_connections: 1, ..Default::default()
        });
        for concurrency in [1, 64] {
            for round in 0..4 {
                let started = Instant::now();
                let mut tasks = JoinSet::new();
                for _ in 0..concurrency {
                    let pool = pool.clone();
                    tasks.spawn(async move {
                        let dst = SocksAddr::Ip("127.0.0.1:80".parse().unwrap());
                        let mut times = Vec::new();
                        for _ in 0..(4096 / concurrency) {
                            let now = Instant::now();
                            let mut stream = pool.open_stream(&dst, false, carrier)
                                .await.unwrap();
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
                    println!("tasks={concurrency} p50={:?} p99={:?} streams/s={rate:.0}",
                        samples[samples.len() / 2], samples[samples.len() * 99 / 100]);
                }
            }
        }
    }).await.unwrap();
}
