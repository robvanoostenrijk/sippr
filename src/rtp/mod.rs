//! RTP: the per-call relay and the port pool it draws from.
//!
//! The relay is deliberately dumb: per call, an even RTP port and the RTCP
//! port above it, each bound on both interfaces, forwarding datagrams between
//! phone and far side verbatim. No SRTP, no codec knowledge, no buffering —
//! audio is opaque payload, and de-jittering is left to the endpoints.

pub mod relay;

use std::collections::BTreeSet;

/// Pool of RTP/RTCP port pairs `(p, p + 1)`, `p` even, handed out per call.
#[derive(Debug)]
pub struct PortPool {
    range: (u16, u16),
    in_use: BTreeSet<u16>,
}

impl PortPool {
    pub fn new(range: (u16, u16)) -> Self {
        Self {
            range,
            in_use: BTreeSet::new(),
        }
    }

    /// Even ports `p` in the range whose RTCP port `p + 1` is in it too.
    fn bases(range: (u16, u16)) -> impl Iterator<Item = u16> {
        let first = range.0.saturating_add(range.0 & 1);
        (first..range.1).step_by(2)
    }

    /// Number of port pairs (= concurrent calls) a range provides.
    pub fn capacity(range: (u16, u16)) -> usize {
        Self::bases(range).count()
    }

    /// Allocate a free pair; returns its (even) RTP port.
    pub fn alloc(&mut self) -> Option<u16> {
        let port = Self::bases(self.range).find(|p| !self.in_use.contains(p))?;
        self.in_use.insert(port);
        Some(port)
    }

    pub fn release(&mut self, port: u16) {
        self.in_use.remove(&port);
    }

    /// Update the range on SIGHUP; pairs still in use stay reserved until
    /// released, even when they fall outside the new range.
    pub fn resize(&mut self, new_range: (u16, u16)) {
        self.range = new_range;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_hands_out_even_pairs_reclaims_and_resizes_safely() {
        assert_eq!(PortPool::capacity((7070, 7089)), 10);
        assert_eq!(PortPool::capacity((7071, 7073)), 1); // only 7072/7073
        assert_eq!(PortPool::capacity((7070, 7070)), 0);

        let mut pool = PortPool::new((7070, 7073));
        assert_eq!(pool.alloc(), Some(7070));
        // Resize while 7070 is still in use: 7070 must not be re-allocated.
        pool.resize((7070, 7075));
        assert_eq!(pool.alloc(), Some(7072));
        assert_eq!(pool.alloc(), Some(7074));
        assert_eq!(pool.alloc(), None);

        pool.release(7070);
        pool.release(7070); // idempotent
        pool.release(9999); // unknown: ignored
        assert_eq!(pool.alloc(), Some(7070));
        assert_eq!(pool.alloc(), None);
    }
}
