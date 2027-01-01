//! Android-specific compatibility code.

pub(crate) mod compatibility;
#[cfg(feature = "android-workbench")]
mod config;
mod browser_local_proxy;
#[cfg(feature = "android-workbench")]
pub(crate) mod credentials;
pub(crate) mod loader;
#[cfg(feature = "android-workbench")]
mod network;
#[cfg(feature = "android-workbench")]
pub(crate) mod private_bidi;
#[cfg(feature = "android-workbench")]
mod relay;
#[cfg(feature = "android-workbench")]
mod scope;
#[cfg(feature = "android-workbench")]
pub(crate) mod self_credentials;
#[cfg(feature = "android-workbench")]
mod socket;

#[cfg(feature = "android-workbench")]
pub(crate) mod transparent_tcp;
