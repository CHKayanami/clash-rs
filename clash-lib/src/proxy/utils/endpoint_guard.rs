use std::sync::Arc;

/// Close the endpoint if dialing fails or the dial future is cancelled.
pub(crate) struct DialEndpointGuard<E, F: Fn(&E)> {
    endpoint: Option<Arc<E>>,
    abort: F,
}

impl<E, F: Fn(&E)> DialEndpointGuard<E, F> {
    pub fn new(endpoint: Arc<E>, abort: F) -> Self {
        Self { endpoint: Some(endpoint), abort }
    }

    pub fn as_arc(&self) -> &Arc<E> {
        self.endpoint.as_ref().expect("armed dial guard")
    }

    pub fn disarm(mut self) -> Arc<E> {
        self.endpoint.take().expect("armed dial guard")
    }
}

impl<E, F: Fn(&E)> Drop for DialEndpointGuard<E, F> {
    fn drop(&mut self) {
        if let Some(endpoint) = &self.endpoint {
            (self.abort)(endpoint);
        }
    }
}
