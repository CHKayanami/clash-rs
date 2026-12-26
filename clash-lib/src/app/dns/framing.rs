//! Shared DNS stream framing helpers (RFC 7766 length-prefix).

#[cfg(test)]
use std::time::Duration;
#[cfg(any(test, feature = "tun", all(target_os = "linux", feature = "ebpf")))]
use std::io;

#[cfg(any(test, feature = "tun", all(target_os = "linux", feature = "ebpf")))]
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::io::{AsyncWrite, AsyncWriteExt};
#[cfg(test)]
use tokio::time::timeout;

pub(crate) async fn write_length_prefixed<S>(stream: &mut S, raw_query: &[u8]) -> anyhow::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let len = u16::try_from(raw_query.len())
        .map_err(|_| anyhow::anyhow!("DNS message too large for stream framing"))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(raw_query).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
pub(crate) async fn read_length_prefixed<S>(
    stream: &mut S,
    query_timeout: Duration,
) -> anyhow::Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let len = timeout(query_timeout, read_message_length(stream))
        .await
        .map_err(|_| anyhow::anyhow!("DNS stream read length timed out"))??;
    if len == 0 {
        anyhow::bail!("invalid DNS stream message length {len}");
    }
    let mut buffer = vec![0; len];
    timeout(query_timeout, stream.read_exact(&mut buffer))
        .await
        .map_err(|_| anyhow::anyhow!("DNS stream read body timed out"))??;
    Ok(buffer)
}

#[cfg(any(test, feature = "tun", all(target_os = "linux", feature = "ebpf")))]
pub(crate) async fn read_message_length<S>(stream: &mut S) -> io::Result<usize>
where
    S: AsyncRead + Unpin,
{
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).await?;
    Ok(usize::from(u16::from_be_bytes(length)))
}
