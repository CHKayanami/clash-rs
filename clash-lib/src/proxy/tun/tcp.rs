use std::sync::Arc;

use clash_netstack::TcpListener;
use futures::StreamExt;
use tokio::task::JoinSet;
use tracing::error;

use crate::Error;
use super::stream::{TcpContext, handle_inbound_netstack_stream};

pub(super) async fn run(mut listener: TcpListener, context: Arc<TcpContext>) -> Result<(), Error> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            stream = listener.next() => match stream {
                Some(stream) => {
                    connections.spawn(handle_inbound_netstack_stream(stream, context.clone()));
                }
                None => return Err(Error::Operation("TUN TCP listener closed".to_owned())),
            },
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result { error!("TUN TCP relay task failed: {error}"); }
            }
        }
    }
}
