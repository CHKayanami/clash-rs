#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(super) use linux::Routes;

#[cfg(windows)]
mod windows;
#[cfg(not(any(windows, target_os = "linux")))]
mod other;
#[cfg(not(target_os = "linux"))]
mod platform;
#[cfg(not(target_os = "linux"))]
pub(super) use platform::Routes;
