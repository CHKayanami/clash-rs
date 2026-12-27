pub mod manager;
pub(crate) mod route_state;

mod utils;

pub(crate) mod dependencies;

use std::{collections::HashMap, sync::Arc};

use crate::proxy::OutboundNode;

pub(crate) struct OutboundSnapshots {
    pub(crate) registry: Arc<HashMap<String, OutboundNode>>,
    pub(crate) providers: HashMap<usize, Arc<Vec<OutboundNode>>>,
}
