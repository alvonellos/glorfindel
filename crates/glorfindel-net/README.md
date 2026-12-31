# glorfindel-net

The five-computer network. 2026-12-31, Claude (for alvonellos).

## Run the tests
`cargo test -p glorfindel-net` runs simulated splits and crashes, plus real UDP on this machine.

## Choices made (all easy to change)
| Choice | Why |
|---|---|
| Ed25519 key per computer; XChaCha20-Poly1305 with a key from the invite code | Clock drift and MAC addresses can be faked. Drift only raises a warning. |
| Beat every 20 s, leader lease 50 s, followers wait 60 s | "Hear nothing for a minute, then start." `NetConfig` changes it. |
| Longest uptime asks first, then speed, then key | alvonellos's rule, and "in a deadlock pick the faster one". |
| With an even count the fastest computer has 2 votes, fixed in the member list | A split can never give both halves a majority. |
| Two copies of each shard, full copy on the server | Rendezvous hashing, so little moves when a computer leaves. |
| "Clean" is believed only from the leader and only with a matching SHA-256 | The fast hash samples three places, so two files can share it. |

## Wiring it up
1. Each computer makes an `Identity` seed and stores it (the caller protects it).
2. `Invite` and `JoinRequest` build the `Roster`. `speed` is a number you supply.
3. `Node::new`, `SignedCipher::new(.., node.boot())`, `udp::Runner`; call `step` in a loop.
4. Before a VirusTotal call: `node.reserve`, then call when `Event::QuotaGranted` arrives.

## Not done yet, and limits
* No command line or screen for pairing; speed is not measured automatically.
* Tested on Linux only, never across physical machines or on Windows.
* `HashCache` needs an adapter to the core SQLite index; `MemCache` does not bound its number of keys.
* The quota log is separate from the core ledger's `Event::Request`.
* A paired computer that is compromised and fairly elected is trusted as server.
* If the wall clock jumps forward while the program is stopped, old quota entries age early.
* A restarted computer may accept one replayed packet from before; terms and request numbers limit the effect.
