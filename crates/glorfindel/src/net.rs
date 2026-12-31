//! `glorfindel net`: pair computers and let them share what they know.
//!
//! NOTE(2026-12-31, Claude for alvonellos): this is the only place where the
//! network crate meets the data folder. Why it is shaped this way: a running
//! scan holds the ledger's lock, so this command reads through the search index
//! (which SQLite shares) and only opens the ledger for the moment it writes.
//! Outside sources are contacted only with `--check`, only by the leader, only
//! after the other computers have confirmed the quota slot, and the lookup
//! crate records `Event::Request` in the ledger before each call goes out.

use std::cell::RefCell;
use std::collections::{BTreeSet, VecDeque};
use std::io::{self, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Subcommand, ValueEnum};
use glorfindel_core::Error;
use glorfindel_core::index::Index;
use glorfindel_core::ledger::Event as LedgerEvent;
use glorfindel_core::store::Store;
use glorfindel_core::verdict::{Opinion, State};
use glorfindel_lookup::core_bridge::{LedgerJournal, opinion};
use glorfindel_lookup::secrets::OsStore;
use glorfindel_lookup::{FileKind, Hash, RequestLog, setup};
use glorfindel_net::config::NetConfig;
use glorfindel_net::identity::Identity;
use glorfindel_net::pairing::{Invite, JoinRequest};
use glorfindel_net::prelude::*;
use glorfindel_net::seal::SignedCipher;
use glorfindel_net::snmp;
use glorfindel_net::udp::{DEFAULT_PORT, Discovery, Runner, join};

/// How computers find each other.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Find {
    /// Everyone on the subnet.
    Broadcast,
    /// The glorfindel multicast group.
    Multicast,
    /// Both.
    Both,
}

/// Network options shared by the commands that use the network.
#[derive(Clone, Debug, clap::Args)]
pub struct Link {
    /// UDP port of the cluster.
    #[arg(long, default_value_t = DEFAULT_PORT)]
    pub port: u16,
    /// How to reach the others.
    #[arg(long, value_enum, default_value = "broadcast")]
    pub find: Find,
    /// Send to this address instead, for example across a VPN. Repeatable.
    #[arg(long)]
    pub peer: Vec<SocketAddr>,
}

impl Link {
    fn discovery(&self) -> Discovery {
        match self.find {
            Find::Broadcast => Discovery::Broadcast,
            Find::Multicast => Discovery::Multicast,
            Find::Both => Discovery::Both,
        }
    }

    fn targets(&self) -> Vec<SocketAddr> {
        if self.peer.is_empty() {
            self.discovery().targets(self.port)
        } else {
            self.peer.clone()
        }
    }

    fn open(&self) -> Result<UdpSocket, Error> {
        self.discovery()
            .open(self.port)
            .map_err(|e| Error::io("network port", e))
    }
}

/// The `net` commands.
#[derive(Debug, Subcommand)]
pub enum NetCommand {
    /// Start a new cluster on this computer and show its invite code.
    Init {
        /// A name for this computer.
        #[arg(long, default_value = "computer")]
        name: String,
    },
    /// Wait for computers that have the invite code and add them.
    Invite {
        #[command(flatten)]
        link: Link,
        /// How long to wait.
        #[arg(long, default_value_t = 120)]
        seconds: u64,
    },
    /// Join the cluster whose invite code is given.
    Join {
        /// The code shown by `net init`.
        code: String,
        /// A name for this computer.
        #[arg(long, default_value = "computer")]
        name: String,
        #[command(flatten)]
        link: Link,
        /// How long to wait for an answer.
        #[arg(long, default_value_t = 60)]
        seconds: u64,
    },
    /// Take part in the cluster until stopped.
    Run {
        #[command(flatten)]
        link: Link,
        /// Stop after this many seconds.
        #[arg(long)]
        seconds: Option<u64>,
        /// When leader, ask the configured outside sources about waiting hashes.
        #[arg(long)]
        check: bool,
        /// Serve read-only statistics by SNMP on this address. Off unless given.
        #[arg(long, requires = "snmp_community")]
        snmp: Option<SocketAddr>,
        /// SNMP community string.
        #[arg(long)]
        snmp_community: Option<String>,
        /// Shorten every timing, for tests on one machine.
        #[arg(long, hide = true)]
        quick: bool,
    },
}

fn failed(message: impl std::fmt::Display) -> Error {
    Error::Config(message.to_string())
}

/// The files that make this computer a member.
struct Home(PathBuf);

impl Home {
    fn read(&self, name: &str) -> Result<Vec<u8>, Error> {
        let path = self.0.join(name);
        std::fs::read(&path).map_err(|e| Error::io(path, e))
    }

    /// Writes a file that only this user can read.
    fn write(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        let path = self.0.join(name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options
            .open(&path)
            .and_then(|mut f| f.write_all(bytes))
            .map_err(|e| Error::io(path, e))
    }

    fn identity(&self) -> Result<Identity, Error> {
        let seed = self.read("identity")?;
        let seed =
            <[u8; 32]>::try_from(seed).map_err(|_| failed("the identity file is damaged"))?;
        Ok(Identity::from_seed(seed))
    }

    /// The identity, made on first use.
    fn identity_or_new(&self) -> Result<Identity, Error> {
        std::fs::create_dir_all(&self.0).map_err(|e| Error::io(&self.0, e))?;
        if !self.0.join("identity").exists() {
            let seed = Identity::random_seed().map_err(failed)?;
            self.write("identity", &seed)?;
        }
        self.identity()
    }

    fn invite(&self) -> Result<Invite, Error> {
        String::from_utf8_lossy(&self.read("invite")?)
            .parse()
            .map_err(failed)
    }

    fn roster(&self) -> Result<Roster, Error> {
        let bytes = self.read("roster")?;
        let (members, tiebreaker): (Vec<Member>, _) =
            postcard::from_bytes(&bytes).map_err(|_| failed("the member list is damaged"))?;
        Roster::new(members, Some(tiebreaker)).map_err(failed)
    }

    fn save_roster(&self, roster: &Roster) -> Result<(), Error> {
        let bytes =
            postcard::to_stdvec(&(roster.members(), roster.tiebreaker())).map_err(failed)?;
        self.write("roster", &bytes)
    }
}

/// MiB hashed per second, measured once so that all computers compare alike.
fn speed() -> u32 {
    let block = vec![0x5A_u8; 8 << 20];
    let start = Instant::now();
    for _ in 0..8 {
        std::hint::black_box(blake3::hash(&block));
    }
    (64.0 / start.elapsed().as_secs_f64().max(0.001)) as u32
}

/// Run one `net` command.
pub fn run(
    command: NetCommand,
    folder: &Path,
    out: &mut dyn Write,
    log: &mut dyn Write,
) -> Result<u8, Error> {
    let home = Home(folder.join("net"));
    let output = |e| Error::io("output", e);
    match command {
        NetCommand::Init { name } => {
            if home.0.join("roster").exists() {
                return Err(failed("this computer already belongs to a cluster"));
            }
            let identity = home.identity_or_new()?;
            let invite = Invite::generate().map_err(failed)?;
            let me = Member::new(identity.id(), &name, speed());
            home.write("invite", invite.code().as_bytes())?;
            home.save_roster(&Roster::new(vec![me], None).map_err(failed)?)?;
            writeln!(out, "Invite code: {}", invite.code()).map_err(output)?;
            writeln!(out, "Keep it private. Next: glorfindel net invite").map_err(output)?;
            Ok(0)
        }
        NetCommand::Invite { link, seconds } => accept(&home, &link, seconds, out),
        NetCommand::Join {
            code,
            name,
            link,
            seconds,
        } => {
            let invite: Invite = code.parse().map_err(failed)?;
            let identity = home.identity_or_new()?;
            let request = JoinRequest::new(&identity, &name, speed(), &invite);
            // Any free port: the answer comes back to wherever we asked from.
            let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| Error::io("network port", e))?;
            let wait = Duration::from_secs(seconds);
            let roster = join(&socket, &link.targets(), &request, &invite, wait)
                .map_err(|e| Error::io("network", e))?;
            let Some(roster) = roster else {
                writeln!(out, "Nobody answered. Is `net invite` running there?").map_err(output)?;
                return Ok(1);
            };
            home.write("invite", invite.code().as_bytes())?;
            home.save_roster(&roster)?;
            writeln!(out, "Joined a cluster of {}.", roster.members().len()).map_err(output)?;
            Ok(0)
        }
        NetCommand::Run {
            link,
            seconds,
            check,
            snmp,
            snmp_community,
            quick,
        } => {
            let snmp = snmp.zip(snmp_community);
            let judge = check.then(|| sources(folder.to_owned()));
            let options = Options {
                link,
                seconds,
                snmp,
                quick,
            };
            take_part(&home, folder, options, judge, out, log)
        }
    }
}

/// Adds newcomers one at a time, restarting with each new member list.
fn accept(home: &Home, link: &Link, seconds: u64, out: &mut dyn Write) -> Result<u8, Error> {
    let output = |e| Error::io("output", e);
    let (identity, invite) = (home.identity()?, home.invite()?);
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut added = 0;
    while Instant::now() < deadline {
        let roster = home.roster()?;
        let node = Node::new(
            identity.clone(),
            roster.clone(),
            NetConfig::default(),
            MemStore::default(),
            MemCache::default(),
            Now::new(0, 0),
        )
        .map_err(failed)?;
        let sealer = SignedCipher::new(
            identity.clone(),
            invite.cluster_key(),
            roster.clone(),
            node.boot(),
        );
        let socket = link.open()?;
        let mut runner = Runner::new(node, sealer, socket, link.targets(), Instant::now())
            .map_err(|e| Error::io("network", e))?;
        runner.accept_joins(Some(invite.clone()));
        let newcomer = loop {
            if Instant::now() >= deadline {
                break None;
            }
            let events = runner
                .step(Duration::from_millis(100))
                .map_err(|e| Error::io("network", e))?;
            let asked = events.into_iter().find_map(|e| match e {
                Event::JoinRequested(member) => Some(member),
                _ => None,
            });
            if asked.is_some() {
                break asked;
            }
        };
        let Some(newcomer) = newcomer else { break };
        let mut members = roster.members().to_vec();
        let known = members.iter().any(|m| m.id == newcomer.id);
        if !known {
            members.push(newcomer.clone());
        }
        let bigger = Roster::new(members, None).map_err(failed)?;
        home.save_roster(&bigger)?;
        runner
            .welcome(newcomer.id, &bigger)
            .map_err(|e| Error::io("network", e))?;
        if !known {
            added += 1;
            let name = newcomer.name.escape_default();
            writeln!(out, "Added {name}.").map_err(output)?;
        }
    }
    writeln!(out, "{added} computers added.").map_err(output)?;
    if added > 1 {
        writeln!(
            out,
            "Run `net join` again on the ones added first, so that all hold the same list."
        )
        .map_err(output)?;
    }
    Ok(u8::from(added == 0))
}

/// The search index as the network's cache. Only judged or received files are
/// answered, so that an unjudged local file is still asked about.
struct IndexCache {
    folder: PathBuf,
    heard: MemCache,
    /// Alarms received from others, waiting to be written to the ledger.
    alarms: Rc<RefCell<Vec<Record>>>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut out = [0; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// What the network says about a source's opinion. Nothing here is ever
/// "clean": the core has no such state.
fn verdict(state: State) -> Verdict {
    match state {
        State::Malicious => Verdict::Malicious,
        State::Suspicious => Verdict::Suspicious,
        State::Known | State::NoDetections | State::NotFound => Verdict::Unknown,
    }
}

impl IndexCache {
    fn indexed(&self, key: &FileKey) -> Option<Vec<Record>> {
        let index = Index::open(&self.folder.join("index.sqlite")).ok()?;
        let mut records = Vec::new();
        for file in index.by_hash(&hex(&key.fast)).ok()? {
            let Some(content) = file.content.filter(|c| c.size == key.size) else {
                continue;
            };
            let opinions = index.opinions(&content.digests.sha256).ok()?;
            let worst = opinions.iter().map(|o| verdict(o.state)).max();
            if let (Some(verdict), Some(sha256)) = (worst, unhex(&content.digests.sha256)) {
                records.push(Record {
                    key: *key,
                    sha256,
                    verdict,
                });
            }
        }
        Some(records)
    }
}

impl HashCache for IndexCache {
    fn get(&self, key: &FileKey) -> Vec<Record> {
        let mut records = self.indexed(key).unwrap_or_default();
        records.extend(self.heard.get(key));
        records.sort_by(|a, b| (a.sha256, b.verdict).cmp(&(b.sha256, a.verdict)));
        records.dedup_by_key(|r| r.sha256);
        records
    }

    fn put(&mut self, record: Record) {
        if record.verdict >= Verdict::Suspicious {
            self.alarms.borrow_mut().push(record.clone());
        }
        self.heard.put(record);
    }
}

/// Writes received alarms to the ledger. Returns those that must wait because a
/// scan holds the lock.
fn keep_alarms(folder: &Path, alarms: Vec<Record>) -> Vec<Record> {
    if alarms.is_empty() {
        return alarms;
    }
    let Ok(mut store) = Store::open(folder) else {
        return alarms;
    };
    let mut events = Vec::new();
    for record in &alarms {
        let sha256 = hex(&record.sha256);
        let state = if record.verdict == Verdict::Malicious {
            State::Malicious
        } else {
            State::Suspicious
        };
        let known = store.index.opinions(&sha256).unwrap_or_default();
        if !known.iter().any(|o| verdict(o.state) >= record.verdict) {
            events.push(LedgerEvent::Verdict(Opinion {
                sha256,
                source: "paired-computer".into(),
                state,
                detail: "reported over the local network".into(),
                license: "private".into(),
                checked: glorfindel_core::meta::now(),
            }));
        }
    }
    match store.record(events) {
        Ok(()) => Vec::new(),
        Err(_) => alarms,
    }
}

/// Asks outside sources about one file and returns what they said.
type Judge = Arc<dyn Fn(&Record) -> Result<Verdict, String> + Send + Sync>;

/// The real [`Judge`]: the lookup crate, which records each request first.
fn sources(folder: PathBuf) -> Judge {
    Arc::new(move |record| {
        let config = glorfindel_lookup::config::Config::load(&folder.join("lookup.toml"))
            .map_err(|e| e.to_string())?;
        let store = Arc::new(Mutex::new(Store::open(&folder).map_err(|e| e.to_string())?));
        let requests =
            RequestLog::open(&folder.join("lookup-requests.jsonl")).map_err(|e| e.to_string())?;
        let journal = LedgerJournal::new(store.clone(), requests);
        let setup = setup::build(&config, &folder, &OsStore, journal)?;
        let sha256 = hex(&record.sha256);
        let hash: Hash = sha256.parse().map_err(|_| "bad hash".to_owned())?;
        let report = setup.engine.lookup(&hash, FileKind::Executable);
        let now = glorfindel_core::meta::now();
        let events = report
            .findings
            .iter()
            .map(|f| LedgerEvent::Verdict(opinion(f, &sha256, now)))
            .collect();
        let mut store = store.lock().unwrap_or_else(|p| p.into_inner());
        store.record(events).map_err(|e| e.to_string())?;
        let worst = store.index.opinions(&sha256).map_err(|e| e.to_string())?;
        Ok(worst
            .iter()
            .map(|o| verdict(o.state))
            .max()
            .unwrap_or_default())
    })
}

fn unix_ms() -> u64 {
    u64::try_from(glorfindel_core::meta::now()).unwrap_or(0)
}

/// Zero where the system won't say, which only affects who asks to lead first.
fn uptime() -> u64 {
    sysinfo::System::uptime().unwrap_or(0)
}

struct Options {
    link: Link,
    seconds: Option<u64>,
    snmp: Option<(SocketAddr, String)>,
    quick: bool,
}

/// Up to this many files are shared or asked about in one go.
const BATCH: usize = 200;

/// Programs and scripts on this computer that nothing is known about yet, without
/// those already `asked` about.
fn waiting(folder: &Path, asked: &BTreeSet<[u8; 32]>) -> Vec<Record> {
    let Ok(index) = Index::open(&folder.join("index.sqlite")) else {
        return Vec::new();
    };
    // The second list, files that seem to hold secrets, is never shared.
    let (files, _secret) = index
        // A file stays in this list until VirusTotal itself has answered, which
        // without a key is never. Reach past those, or the rest never gets a turn.
        .lookup_candidates("virustotal", asked.len() + BATCH)
        .unwrap_or_default();
    files
        .into_iter()
        .filter_map(|f| f.content)
        .filter_map(|c| {
            let key = FileKey {
                size: c.size,
                fast: unhex(&c.fast)?,
            };
            Some(Record {
                key,
                sha256: unhex(&c.digests.sha256)?,
                verdict: Verdict::Unknown,
            })
        })
        .filter(|record| !asked.contains(&record.sha256))
        .take(BATCH)
        .collect()
}

fn take_part(
    home: &Home,
    folder: &Path,
    options: Options,
    judge: Option<Judge>,
    out: &mut dyn Write,
    log: &mut dyn Write,
) -> Result<u8, Error> {
    let output = |e: io::Error| Error::io("output", e);
    let network = |e: io::Error| Error::io("network", e);
    let (identity, roster, invite) = (home.identity()?, home.roster()?, home.invite()?);
    let mut config = NetConfig::default();
    let mut refresh_every = Duration::from_secs(60);
    if options.quick {
        config.heartbeat_ms = 400;
        config.leader_lease_ms = 1_500;
        config.follower_timeout_ms = 2_000;
        config.stagger_ms = 300;
        config.alone_after_ms = 3_000;
        refresh_every = Duration::from_secs(1);
    }
    let alarms = Rc::new(RefCell::new(Vec::new()));
    let cache = IndexCache {
        folder: folder.to_owned(),
        heard: MemCache::default(),
        alarms: alarms.clone(),
    };
    let started = Instant::now();
    let node = Node::new(
        identity.clone(),
        roster.clone(),
        config,
        FileStore::new(home.0.join("state")),
        cache,
        // The real time: starting from zero would look like a clock that jumped by
        // decades, and push every remembered request that far into the future.
        Now::new(0, unix_ms()),
    )
    .map_err(failed)?;
    let sealer = SignedCipher::new(identity, invite.cluster_key(), roster, node.boot());
    let socket = options.link.open()?;
    let mut runner =
        Runner::new(node, sealer, socket, options.link.targets(), started).map_err(network)?;

    let status = Arc::new(Mutex::new(Status::default()));
    if let Some((address, community)) = options.snmp {
        let socket = UdpSocket::bind(address).map_err(|e| Error::io("SNMP port", e))?;
        let status = status.clone();
        thread::spawn(move || {
            loop {
                let now = status.lock().unwrap_or_else(|p| p.into_inner()).clone();
                if snmp::serve_one(&socket, &community, &now).is_err() {
                    thread::sleep(Duration::from_millis(100));
                }
            }
        });
    }

    runner.node.set_status(Status {
        uptime_secs: uptime(),
        ..Status::default()
    });
    let mut asked = BTreeSet::new();
    let mut to_judge: VecDeque<Record> = VecDeque::new();
    let mut unresolved: Vec<Record> = Vec::new();
    let mut slot = None;
    let mut judging: Option<(Record, thread::JoinHandle<Result<Verdict, String>>)> = None;
    let mut refresh_at = Instant::now() + Duration::from_millis(config.follower_timeout_ms);
    let mut caught = 0;
    // After a failure, such as a ledger that a scan has locked, wait before the
    // next try, twice as long each time.
    let mut judge_after = Instant::now();
    let mut pause = refresh_every;
    while options
        .seconds
        .is_none_or(|s| started.elapsed() < Duration::from_secs(s))
    {
        let mut events = runner.step(Duration::from_millis(100)).map_err(network)?;
        let now = runner.now();

        if Instant::now() >= refresh_at {
            refresh_at = Instant::now() + refresh_every;
            for record in waiting(folder, &asked) {
                if asked.insert(record.sha256) {
                    let actions = runner.node.lookup(now, record.key);
                    unresolved.push(record);
                    runner.perform(actions, &mut events);
                }
            }
            let mine = Status {
                uptime_secs: uptime(),
                files_caught: caught,
                queue_depth: to_judge.len() as u32,
                leader: runner.node.is_leader(now),
                ..Status::default()
            };
            runner.node.set_status(mine.clone());
            *status.lock().unwrap_or_else(|p| p.into_inner()) = mine;
        }

        // Events can cause more events, so work through them as a queue.
        let mut queue: VecDeque<Event> = events.into();
        while let Some(event) = queue.pop_front() {
            let mut more = Vec::new();
            match event {
                // A new server has not heard what was said before: say it again.
                Event::BecameLeader { .. } => {
                    asked.clear();
                    writeln!(out, "This computer is now the server.").map_err(output)?
                }
                Event::Following(id) => {
                    asked.clear();
                    writeln!(out, "Server: {id:?}").map_err(output)?;
                }
                Event::LostLeadership => {
                    slot = None;
                    writeln!(out, "No longer the server.").map_err(output)?;
                }
                Event::Alone => {
                    writeln!(out, "Nobody else answers. Carrying on alone.").map_err(output)?
                }
                Event::NoLongerAlone => {
                    writeln!(out, "Another computer is back.").map_err(output)?
                }
                Event::Unknown(key) => {
                    for record in unresolved.iter().filter(|r| r.key == key) {
                        let actions = runner.node.announce(now, record.clone());
                        runner.perform(actions, &mut more);
                    }
                    unresolved.retain(|r| r.key != key);
                }
                Event::Found { key, resolution } => {
                    if resolution.alarming() {
                        caught += 1;
                        writeln!(
                            out,
                            "Warning: another computer flags a file of {} bytes.",
                            key.size
                        )
                        .map_err(output)?;
                    }
                    unresolved.retain(|r| r.key != key);
                }
                Event::Judge(record) => to_judge.push_back(record),
                Event::QuotaGranted(id) if slot == Some(id) => {
                    slot = None;
                    if let (Some(judge), Some(record)) = (&judge, to_judge.pop_front()) {
                        let (judge, copy) = (judge.clone(), record.clone());
                        judging = Some((record, thread::spawn(move || judge(&copy))));
                    }
                }
                Event::QuotaExpired(id) if slot == Some(id) => slot = None,
                Event::StorageFailed(why) => {
                    writeln!(log, "Cannot save network state: {why}").map_err(output)?
                }
                Event::ClockDrift { peer, offset_ms } => {
                    writeln!(log, "Clock of {peer:?} differs by {offset_ms} ms.").map_err(output)?
                }
                Event::QuotaGranted(_) | Event::QuotaExpired(_) | Event::JoinRequested(_) => {}
            }
            queue.extend(more);
        }

        if judging.as_ref().is_some_and(|(_, t)| t.is_finished())
            && let Some((mut record, thread)) = judging.take()
        {
            let result = thread.join();
            if matches!(result, Ok(Ok(_))) {
                pause = refresh_every;
            }
            match result {
                Ok(Ok(found)) if found >= Verdict::Suspicious => {
                    record.verdict = found;
                    let actions = runner.node.announce(runner.now(), record);
                    runner.perform(actions, &mut Vec::new());
                    caught += 1;
                }
                Ok(Ok(_)) => {}
                Ok(Err(why)) => {
                    writeln!(log, "Lookup failed, trying again later: {why}").map_err(output)?;
                    to_judge.push_back(record);
                    judge_after = Instant::now() + pause;
                    pause = (pause * 2).min(refresh_every * 30);
                }
                Err(_) => writeln!(log, "Lookup stopped unexpectedly.").map_err(output)?,
            }
        }

        if judge.is_some()
            && slot.is_none()
            && judging.is_none()
            && !to_judge.is_empty()
            && Instant::now() >= judge_after
        {
            // Refused while following or out of quota; tried again next round.
            if let Ok((id, actions)) = runner.node.reserve(runner.now()) {
                slot = Some(id);
                let mut events = Vec::new();
                runner.perform(actions, &mut events);
                // A lone computer is granted at once, with no packet to wait for.
                if events.contains(&Event::QuotaGranted(id))
                    && let (Some(judge), Some(record)) = (&judge, to_judge.pop_front())
                {
                    slot = None;
                    let (judge, copy) = (judge.clone(), record.clone());
                    judging = Some((record, thread::spawn(move || judge(&copy))));
                }
            }
        }

        let waiting = std::mem::take(&mut *alarms.borrow_mut());
        let kept = keep_alarms(folder, waiting);
        alarms.borrow_mut().extend(kept);
    }
    Ok(0)
}

#[cfg(test)]
#[path = "net_tests.rs"]
mod tests;
