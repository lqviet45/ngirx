//! The NgirX request pipeline: routing, reverse proxying, static files and
//! access logging, on top of `tokio` and `hyper`.

pub mod auth;
pub mod body;
pub mod cache;
pub mod compress;
pub mod metrics;
pub mod proxy;
pub mod ratelimit;
pub mod router;
pub mod server;
pub mod static_files;
pub mod stream;
pub mod upstream;
pub mod upstream_tls;

pub use server::Server;

/// Value sent in the `Server` response header.
pub const SERVER_HEADER: &str = concat!("ngirx/", env!("CARGO_PKG_VERSION"));
