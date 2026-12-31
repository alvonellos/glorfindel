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
    pairing::{Invite, JoinRequest, Welcome},
    roster::Roster,
    seal::{MAX_PACKET, Sealer},
    store::StateStore,
};
use socket2::SockRef;
use std::{
    collections::BTreeMap,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// The usual cluster port.
pub const DEFAULT_PORT: u16 = 47_474;
/// The usual multicast group, in the range reserved for one organisation.
pub const MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 71, 70);

/// How computers find each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Discovery {
    /// Everyone on the subnet. Works almost everywhere.
    Broadcast,
    /// Only computers that joined [`MULTICAST_GROUP`]; quieter.
    Multicast,
    /// Both, for networks where one of them is filtered.
    Both,
}

impl Discovery {
    /// Where announcements go.
    pub fn targets(self, port: u16) -> Vec<SocketAddr> {
        let at = |ip| SocketAddr::V4(SocketAddrV4::new(ip, port));
        match self {
            Discovery::Broadcast => vec![at(Ipv4Addr::BROADCAST)],
            Discovery::Multicast => vec![at(MULTICAST_GROUP)],
            Discovery::Both => vec![at(Ipv4Addr::BROADCAST), at(MULTICAST_GROUP)],
        }
    }

    /// Opens the cluster socket on every interface.
    pub fn open(self, port: u16) -> io::Result<UdpSocket> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?;
        socket.set_broadcast(true)?;
        if self != Discovery::Broadcast {
            socket.join_multicast_v4(&MULTICAST_GROUP, &Ipv4Addr::UNSPECIFIED)?;
        }
        Ok(socket)
    }
}

/// Most packets handled after the wait in one [`Runner::step`].
const MAX_DRAIN: usize = 256;

/// Lets a socket broadcast and send packets of any size up to [`MAX_PACKET`].
///
/// NOTE(2026-12-31, Claude): a Mac refuses packets over 9216 bytes unless the
/// send buffer is larger. A vote carries the day's request log, so on a busy day
/// it can be bigger than that, and the Mac's vote would be lost without a word.
/// Found by the first test run on a Mac.
///
/// ```
/// let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
/// glorfindel_net::udp::prepare(&socket)?;
/// let largest = vec![0; glorfindel_net::seal::MAX_PACKET];
/// socket.send_to(&largest, socket.local_addr()?)?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn prepare(socket: &UdpSocket) -> io::Result<()> {
    socket.set_broadcast(true)?;
    let options = SockRef::from(socket);
    if options.send_buffer_size()? < 2 * MAX_PACKET {
        options.set_send_buffer_size(2 * MAX_PACKET)?;
    }
    Ok(())
}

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
    /// Set while this computer accepts newcomers.
    invite: Option<Invite>,
    /// Where each join request came from.
    joiners: BTreeMap<NodeId, SocketAddr>,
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
        prepare(&socket)?;
        Ok(Runner {
            node,
            sealer,
            socket,
            broadcast,
            known: BTreeMap::new(),
            started,
            buffer: vec![0; MAX_PACKET],
            invite: None,
            joiners: BTreeMap::new(),
        })
    }

    /// Starts (or with `None` stops) listening for join requests.
    pub fn accept_joins(&mut self, invite: Option<Invite>) {
        self.invite = invite;
        self.joiners.clear();
    }

    /// Sends the new member list to a computer that asked to join. The caller
    /// builds `roster`, including the newcomer, and restarts with it.
    pub fn welcome(&mut self, joiner: NodeId, roster: &Roster) -> io::Result<bool> {
        let (Some(invite), Some(addr)) = (&self.invite, self.joiners.get(&joiner)) else {
            return Ok(false);
        };
        let datagram = Welcome::new(roster, invite).to_datagram();
        self.socket.send_to(&datagram, addr).map(|_| true)
    }

    fn on_join(&mut self, n: usize, addr: SocketAddr, events: &mut Vec<Event>) {
        let Some(invite) = &self.invite else { return };
        let Some(request) = JoinRequest::from_datagram(&self.buffer[..n]) else {
            return;
        };
        let Ok(member) = request.admit(invite) else {
            return;
        };
        // A handful of computers at most; bounded against a talkative one.
        if self.joiners.len() < 16 && self.joiners.insert(member.id, addr).is_none() {
            events.push(Event::JoinRequested(member));
        }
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
                if self.buffer[..n].starts_with(crate::pairing::JOIN_MAGIC) {
                    self.on_join(n, addr, events);
                } else if let Ok((from, envelope)) = self.sealer.open(&self.buffer[..n]) {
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

/// Asks the cluster to admit this computer and waits for the member list.
/// `socket` should be unused; `targets` is usually [`Discovery::targets`].
pub fn join(
    socket: &UdpSocket,
    targets: &[SocketAddr],
    request: &JoinRequest,
    invite: &Invite,
    wait: Duration,
) -> io::Result<Option<Roster>> {
    prepare(socket)?;
    let deadline = Instant::now() + wait;
    let datagram = request.to_datagram();
    let mut buffer = vec![0; MAX_PACKET];
    while Instant::now() < deadline {
        for target in targets {
            // One unreachable route must not stop the others.
            let _ = socket.send_to(&datagram, target);
        }
        socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        match socket.recv_from(&mut buffer) {
            Ok((n, _)) => {
                if let Ok(roster) = Welcome::open(&buffer[..n], invite) {
                    return Ok(Some(roster));
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionReset
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}
