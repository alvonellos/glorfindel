//! The only file that touches the network.
//!
//! 2026-12-31, Claude (for alvonellos). Why: keep sockets out of the logic.
//! Idea: plain `std` UDP and a single thread calling [`Runner::step`]; no async
//! runtime to pull in. Computers are found by broadcast, then answered directly
//! at the address their last authentic packet came from.

use crate::{
    identity::NodeId,
    lookup::HashCache,
    message::Envelope,
    node::{Action, Event, Node, Now},
    seal::{MAX_PACKET, Sealer},
    store::StateStore,
};
use std::{
    collections::BTreeMap,
    io,
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Most packets handled after the wait in one [`Runner::step`].
const MAX_DRAIN: usize = 256;

/// Drives a [`Node`] over a socket.
pub struct Runner<S: StateStore, C: HashCache, K: Sealer> {
    /// The state machine, for status updates and lookups.
    pub node: Node<S, C>,
    sealer: K,
    socket: UdpSocket,
    /// Where broadcasts go, e.g. `255.255.255.255:47474`.
    broadcast: Vec<SocketAddr>,
    known: BTreeMap<NodeId, SocketAddr>,
    started: Instant,
    buffer: Vec<u8>,
}

impl<S: StateStore, C: HashCache, K: Sealer> Runner<S, C, K> {
    /// `started` must be the instant used as `mono_ms = 0` when creating `node`.
    pub fn new(
        node: Node<S, C>,
        sealer: K,
        socket: UdpSocket,
        broadcast: Vec<SocketAddr>,
        started: Instant,
    ) -> io::Result<Self> {
        socket.set_broadcast(true)?;
        Ok(Runner {
            node,
            sealer,
            socket,
            broadcast,
            known: BTreeMap::new(),
            started,
            buffer: vec![0; MAX_PACKET],
        })
    }

    /// The address this runner listens on.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// The current time on both clocks.
    pub fn now(&self) -> Now {
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Now::new(
            self.started.elapsed().as_millis() as u64,
            unix.as_millis() as u64,
        )
    }

    /// Waits up to `wait` for packets, runs the timers, and returns events.
    pub fn step(&mut self, wait: Duration) -> io::Result<Vec<Event>> {
        let mut events = Vec::new();
        let actions = self.node.tick(self.now());
        self.perform(actions, &mut events);
        let deadline = Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            self.socket.set_read_timeout(Some(left))?;
            if !self.receive_one(&mut events)? {
                break;
            }
        }
        // Then empty the queue, so a slow caller cannot fall ever further
        // behind. Bounded so that a flood cannot starve the timers.
        self.socket.set_nonblocking(true)?;
        let mut drained = Ok(true);
        for _ in 0..MAX_DRAIN {
            drained = self.receive_one(&mut events);
            if !matches!(drained, Ok(true)) {
                break;
            }
        }
        self.socket.set_nonblocking(false)?;
        drained?;
        Ok(events)
    }

    /// Handles one packet; `false` when none was waiting.
    fn receive_one(&mut self, events: &mut Vec<Event>) -> io::Result<bool> {
        match self.socket.recv_from(&mut self.buffer) {
            Ok((n, addr)) => {
                // Junk and forgeries are dropped silently by design.
                if let Ok((from, envelope)) = self.sealer.open(&self.buffer[..n]) {
                    self.known.insert(from, addr);
                    let actions = self.node.receive(self.now(), from, envelope.message);
                    self.perform(actions, events);
                }
                Ok(true)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(false)
            }
            // Windows reports an unreachable peer as a reset on receive.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// Carries out actions, including those from calls made on [`Runner::node`].
    pub fn perform(&mut self, actions: Vec<Action>, events: &mut Vec<Event>) {
        for action in actions {
            match action {
                Action::Emit(e) => events.push(e),
                Action::Send(envelope) => self.transmit(&envelope),
            }
        }
    }

    /// Losing a packet is normal for UDP, so send errors are ignored; the
    /// protocol retries.
    fn transmit(&mut self, envelope: &Envelope) {
        let Ok(packet) = self.sealer.seal(envelope) else {
            return;
        };
        match self.known.get(&envelope.to) {
            Some(addr) => {
                let _ = self.socket.send_to(&packet, addr);
            }
            None => {
                for addr in &self.broadcast {
                    let _ = self.socket.send_to(&packet, addr);
                }
            }
        }
    }
}
