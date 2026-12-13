//! SIP subsystem: message model, digest auth, transaction timers, SDP
//! masquerading, and the B2BUA engine (event loop + handlers).

pub mod digest;
pub mod engine;
pub mod message;
pub mod sdp;
pub mod transaction;
mod util;
