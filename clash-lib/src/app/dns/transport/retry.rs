use tracing::debug;

#[derive(Debug, thiserror::Error)]
#[error("DNS connection failed: {0}")]
pub(crate) struct ConnectionFailure(#[source] pub anyhow::Error);

// UpstreamPool bounds both attempts with the same deadline.
pub(super) async fn exchange_with_retry<Fut>(
    label: &'static str,
    once: impl Fn() -> Fut,
) -> anyhow::Result<Vec<u8>>
where
    Fut: Future<Output = anyhow::Result<Vec<u8>>>,
{
    match once().await {
        Ok(response) => Ok(response),
        Err(first) if first.is::<ConnectionFailure>() => {
            debug!(
                transport = label,
                "DNS connection failed; retrying: {first}"
            );
            once().await.map_err(|error| {
                error.context(format!("{label} retry failed (first: {first})"))
            })
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test(start_paused = true)]
    async fn retry_shares_the_original_deadline() {
        use tokio::time::{Duration, sleep, timeout};

        let attempts = AtomicUsize::new(0);
        let result = timeout(Duration::from_secs(5),
            exchange_with_retry("test", || async {
                let attempt = attempts.fetch_add(1, Ordering::Relaxed);
                sleep(Duration::from_secs(3)).await;
                if attempt == 0 {
                    Err(ConnectionFailure(anyhow::anyhow!("closed")).into())
                } else {
                    Ok(vec![1])
                }
            }),
        ).await;
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn only_connection_failures_are_retried() {
        let attempts = AtomicUsize::new(0);
        let result = exchange_with_retry("test", || {
            attempts.fetch_add(1, Ordering::Relaxed);
            async { Err(anyhow::anyhow!("request timed out")) }
        })
        .await;
        assert!(result.is_err());
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        let result = exchange_with_retry("test", || {
            let attempt = attempts.fetch_add(1, Ordering::Relaxed);
            async move {
                if attempt == 1 {
                    Err(ConnectionFailure(anyhow::anyhow!("connection closed"))
                        .into())
                } else {
                    Ok(vec![1])
                }
            }
        })
        .await;
        assert_eq!(result.unwrap(), vec![1]);
        assert_eq!(attempts.load(Ordering::Relaxed), 3);
    }
}
