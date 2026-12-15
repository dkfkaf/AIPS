//! Rust implementation of the AIPS engine.

// Declare each variant next to its stable log label. Keep numeric IDs and attributes intact.
macro_rules! string_enum {
    ($(#[$attr:meta])* pub enum $name:ident {
        $($(#[$item:meta])* $variant:ident $(= $id:literal)? => $label:literal),+ $(,)?
    }) => {
        $(#[$attr])*
        pub enum $name {
            $($(#[$item])* $variant $(= $id)?),+
        }

        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $label),+ }
            }
        }
    };
}

pub mod ai;
pub mod ai_protocol;
pub mod capture;
pub mod cli;
pub mod engine;
pub mod events;
pub mod flow;
pub mod live;
pub mod nfqueue;
pub mod packet;
pub mod reassembly;
pub mod rules;
mod socket_wait;
