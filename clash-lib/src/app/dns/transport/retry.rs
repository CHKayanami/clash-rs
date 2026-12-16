use std::time::Duration;
use tokio::time::timeout;
use tracing::debug;

#[derive(Debug, thiserror::Error)]
#[error("DNS connection failed: {0}")]
pub(crate) struct ConnectionFailure(#[source] pub anyhow::Error);

// The initial attempt and any connection retry share one deadline.
pub(super) async fn exchange_with_budget<Fut>(
    label: &'static str,
    query_timeout: Duration,
    dial_timeout: Duration,
    once: impl Fn() -> Fut,
) -> anyhow::Result<Vec<u8>>
where
    Fut: Future<Output = anyhow::Result<Vec<u8>>>,
{
    let budget = query_timeout + dial_timeout;
    timeout(budget, exchange_with_retry(label, once))
        .await
        .map_err(|_| {
            anyhow::anyhow!("{label} query budget exhausted after {budget:?}")
        })?
}

async fn exchange_with_retry<Fut>(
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
        use tokio::time::sleep;

        let attempts = AtomicUsize::new(0);
        let result = exchange_with_budget(
            "test",
            Duration::from_secs(3),
            Duration::from_secs(2),
            || async {
                let attempt = attempts.fetch_add(1, Ordering::Relaxed);
                sleep(Duration::from_secs(3)).await;
                if attempt == 0 {
                    Err(ConnectionFailure(anyhow::anyhow!("closed")).into())
                } else {
                    Ok(vec![1])
                }
            },
        )
        .await;
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        assert_eq!(
            result.unwrap_err().to_string(),
            "test query budget exhausted after 5s"
        );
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
