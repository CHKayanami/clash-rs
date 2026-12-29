use crate::proxy::ProxyStream;
use tokio::io::{BufStream, DuplexStream};

pub mod echo;
pub mod noop;

impl ProxyStream for BufStream<DuplexStream> {}
