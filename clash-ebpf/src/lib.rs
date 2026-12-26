#[cfg(not(target_os = "linux"))]
compile_error!("clash-ebpf is supported only on Linux");

mod bpf;
mod config;
mod interfaces;
mod listener;
mod manager;

mod netlink;
mod netns;
mod redirect_peer;
mod tcp_owners;
mod session;

pub use clash_ebpf_common::DAE_BYPASS_MARK;
pub use config::{EbpfConfig, StaticRules};
pub use clash_ebpf_common::bypass;
pub use listener::EbpfListener;
pub use manager::{EbpfError, EbpfManager};
pub use session::EbpfSession;
