//! Android-specific compatibility code.

#[cfg(feature = "android-workbench")]
mod browser_local_proxy;
pub(crate) mod compatibility;
#[cfg(feature = "android-workbench")]
mod config;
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
