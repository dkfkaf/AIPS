//! Shadow inference uses owned snapshots only.
mod client;
mod features;
mod transport;
pub use client::Client;
pub use features::{Schedule, Stamp};
