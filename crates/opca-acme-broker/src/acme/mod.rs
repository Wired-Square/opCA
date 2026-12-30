//! The broker's own ACME server (RFC 8555): what it records, how it issues, and how it validates.

/// An enum spelt as fixed text, with `as_str` and `parse` for each way across.
macro_rules! named {
    ($(#[$meta:meta])* pub enum $name:ident { $($variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }

            pub fn parse(text: &str) -> Option<Self> {
                match text {
                    $($text => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl $crate::acme::Named for $name {
            fn as_str(self) -> &'static str {
                Self::as_str(self)
            }

            fn parse(text: &str) -> Option<Self> {
                Self::parse(text)
            }
        }
    };
}

trait Named: Copy {
    fn as_str(self) -> &'static str;
    fn parse(text: &str) -> Option<Self>;
}

pub(crate) mod issue;
pub(crate) mod listener;
mod problem;
pub mod request;
pub(crate) mod server;
pub mod store;
pub mod validate;

pub use issue::{Issuer, check_identifier};
pub use problem::{Problem, ProblemType};
pub use server::ORDER_LIFETIME;
pub use store::Store;
