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

## Using it from the command line
| Command | What it does |
|---|---|
| `glorfindel net init` | Starts a cluster and shows the invite code |
| `glorfindel net invite` | Waits for computers that have the code and adds them |
| `glorfindel net join CODE` | Joins. Allow UDP port 47474 in the firewall |
| `glorfindel net run [--check]` | Takes part. With `--check`, the server asks outside sources |

`--find multicast` or `both` changes discovery; `--peer IP:PORT` reaches across a VPN.
`--snmp 127.0.0.1:1161 --snmp-community X` serves read-only statistics (off by default;
SNMP v2c sends the community unencrypted).

Packets are signed by a session key with a 24 hour certificate that the computer's
long-term key issues. After five minutes of silence a computer says it is alone and
carries on.

## Not done yet, and limits
* A changed member list takes effect only when every computer on it has been seen with it, so
  run `net join` again on the others. Removing a computer needs a new invite code everywhere.
* The identity and invite files are readable only by the user, but not sealed with DPAPI or a keychain.
* Tested on Linux only, never across physical machines or on Windows. Multicast delivery is untested.
* A clock more than two hours wrong makes a computer's packets refused.
* A paired computer that is compromised and fairly elected is trusted as server.
* If the wall clock jumps forward while the program is stopped, old quota entries age early.
* A restarted computer may accept one replayed packet from before; terms and request numbers limit the effect.
* The shared quota count sits beside the per-computer `Event::Request` records in each ledger.
