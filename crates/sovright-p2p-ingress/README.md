# sovright-p2p-ingress

Native Zcash P2P ingress daemon for the Sovright relay network.

This is an MVP for timing and ingress experiments. It discovers Zcash mainnet
peers, performs the P2P handshake, listens for block inventory, requests block
payloads, and logs first-seen events. Optional crawler mode learns additional
peers from `addr` gossip and rotates through a bounded peer queue.

It does not consensus-validate blocks and does not submit blocks. Use Zebra as
the validation path.

## Run

```sh
RUST_LOG=info cargo run -p sovright-p2p-ingress
```

Useful environment variables:

```text
SOVRIGHT_P2P_DNS_SEEDS=dnsseed.z.cash,dnsseed.str4d.xyz,mainnet.seeder.zfnd.org,mainnet.is.yolo.money
SOVRIGHT_P2P_PEERS=1.2.3.4:8233
SOVRIGHT_P2P_MAX_PEERS=8
SOVRIGHT_P2P_CRAWLER_ENABLED=false
SOVRIGHT_P2P_CRAWLER_MAX_KNOWN_PEERS=5000
SOVRIGHT_P2P_CRAWLER_MAX_ADDR_PER_MESSAGE=1000
SOVRIGHT_P2P_CRAWLER_DRAIN_INTERVAL_SECS=5
SOVRIGHT_P2P_EVENT_LOG=/var/log/bedrock/zcash-p2p-ingress.jsonl
SOVRIGHT_P2P_RELAY_PEERS=10.40.0.3:8333
SOVRIGHT_P2P_RELAY_AUTH_KEY_HEX=<64 hex chars>
```

When crawler mode is enabled, the daemon still only makes outbound Zcash P2P
connections. It does not open an inbound listener, submit blocks, or forward to
FORGE unless the separate FORGE bridge settings are configured.

Measurement events include `p2p_connect_timing`, `p2p_handshake_timing`,
`p2p_ping_rtt`, `p2p_block_inv`, `p2p_getdata_sent`, and
`p2p_block_received`. These events are advisory telemetry only; crawler mode
does not rotate connections by score yet.

`p2p_block_received` is written as a block arrives, before it is parsed, and
counts deliveries. It no longer carries `miner_script` or `miner_tag`: those are on
a separate `p2p_block_coinbase` event, written once the body has parsed and matched
its header, whatever happens to the send. Join on `consensus_hash`, per block; do not
count it as a delivery. `hash` is the relay's internal id, not the chain's.

The line is best effort, with no exactly-once guarantee: a block can have no line,
one line or several, so consumers must process it idempotently. Lines that repeat a
pair of `miner_script` and `miner_tag` are duplicates. Different pairs under one
`consensus_hash` are a conflict, and a consumer must report no miner rather than pick
one, because one hash does not mean one body. See
[Block attribution](../../docs/integration/block-attribution.md) for the rule, the
migration order and sample data. Without a bridge, the first transaction is read
without validating the body against the header. Any extracted fields are emitted
as `p2p_block_coinbase_unverified`, not as validated attribution.

The FORGE bridge is disabled unless both `SOVRIGHT_P2P_RELAY_PEERS` and
`SOVRIGHT_P2P_RELAY_AUTH_KEY_HEX` are configured.
`SOVRIGHT_P2P_RELAY_DATA_SHARDS` and `SOVRIGHT_P2P_RELAY_PARITY_SHARDS`
override the default `10+3` FEC profile for relay traffic; they must match the
relay daemon and receiving sidecar.

## Refused block bodies

`forward_block` validates a block body before forwarding it. A refused body is
visible in two places:

- The Prometheus counter `sovright_p2p_ingress_block_body_rejected_total{reason}`
  counts refusals from P2P peers and the pool gateway. `reason` is one of
  `too_large`, `invalid_header_length`, `header_target`, `invalid_count`,
  `empty_transactions`, `transaction`, `transaction_boundary`, `trailing_bytes`,
  `duplicate_txid` and `merkle_mismatch`. It is the only label.
- The `p2p_block_body_rejected` JSON event identifies each refusal from a P2P
  peer, with `peer`, `hash`, `consensus_hash`, `reason`, `detail` and `bytes`.
  Pool gateway refusals are logged with their block hash instead.

The counter reaches Prometheus through a textfile, as the sidecar's do. Set
`SOVRIGHT_P2P_METRICS_TEXTFILE` to a `.prom` path that a textfile collector reads:

```text
SOVRIGHT_P2P_METRICS_TEXTFILE=/var/lib/sovright-p2p-ingress/metrics.prom
```

The file is rewritten every 30 seconds and starts at zero. It is written only
while the relay bridge is enabled, and testnet rejects the setting. Give each
process its own path: a collector refuses identical series from two files.

Nothing here is an alert. Monitoring needs the collector to read this path and a
rule of its own, for example:

```text
increase(sovright_p2p_ingress_block_body_rejected_total{reason="transaction"}[15m]) > 0
```

A block from a P2P peer must first have a header whose consensus hash meets the
target its own nBits state, within the network's limit. Anything else is refused as
`header_target` before it takes a parse permit. This is an anti-garbage check, not
proof of work: it does not verify the Equihash solution or the current difficulty,
a sender can pick an easy nBits, and a real header passes it with any body. The
pool gateway checks the target itself.

`transaction` and `trailing_bytes` can mean a valid block in a layout this reader
does not know, so they are the reasons to watch around a network upgrade.
`trailing_bytes` is reported only once the transactions match the header. A
refused hash that later appears on chain is only a lead, because a bad body can
carry a real block's header. It was a false rejection only if the node accepted
those same bytes, and the event records their length, not a digest. Parsing is not
consensus validation: these checks do not decide which transaction versions a
height allows, and a block that passes them can still be invalid.

### Emergency bypass for unreadable bodies

If the transaction reader meets a layout it cannot read, every valid block carrying
it is refused and the relay loses its speed advantage. Zebra still gets the block
over P2P, so the chain is not at risk. For that case, and only that case, there is a
bypass. It is off by default and has two independent switches:

```text
SOVRIGHT_P2P_RELAY_FORWARD_UNREADABLE_BLOCKS=true   # ingress
submit_unreadable_blocks = true                     # sidecar, under [submit_gate]
```

Zebra remains the consensus authority.

**A bypassed body has not passed the Merkle or duplicate-txid checks.** The reader
stopped before it had every txid, so neither check could run, and Zebra is the only
validator of those bytes. Only a `transaction` refusal qualifies. `trailing_bytes`,
`merkle_mismatch`, `duplicate_txid` and every other reason stay refused, including a
repeated txid among the transactions read before the failure.

| Still enforced | Ingress | Sidecar |
|---|---|---|
| Size and header length | Yes | Yes |
| Header meets its target, and a valid Equihash solution | Yes | Yes |
| One parse at a time, dedup | Yes | Gate lock, dedup |
| Parent and height window | No | Yes, the bypass needs the gate on |

A bypassed body goes out as raw segments only. It earns and costs the peer nothing,
has no coinbase line, and does not record its header as forwarded, so a forged body
cannot hide the real one in the ingress dedup. `unverified` is what the sender saw:
nothing on the wire says so, so each sidecar reads the body itself and applies its
own switch. Compact and short-ID candidates stay strict.

**Networks.** The proof-of-work check is the relay node's, limited to the mainnet
target range on either network. A testnet block inside that range qualifies. A
testnet minimum-difficulty block is refused at both ends, as it would be at the first
relay.

**Budgets.** These bound the cost of bodies nothing could check. They do not guarantee
recovery: a block that validates is outside them, but anyone holding a real header can
use them up before the real unreadable body arrives, and that body is then refused
until the budget refreshes. Honest copies of a block are identical, so they use one
place at ingress.

| | Ingress | Sidecar |
|---|---|---|
| Limits | Different bodies per header | Zebra attempts per block |
| Setting | `SOVRIGHT_P2P_RELAY_UNREADABLE_BODIES_PER_HEADER` | `unreadable_attempts_per_block`, under `[submit_gate]` |
| Default | 4, at least 1 | 4 |
| Refreshes | Each sent entry expires `SOVRIGHT_P2P_RELAY_FORWARD_DEDUP_WINDOW_SECS` (30) after send; a failed or cancelled attempt is released. The list holds the larger of `SOVRIGHT_P2P_RELAY_FORWARD_DEDUP_CAPACITY` (64) and the per-header limit, and refuses new unreadable bodies when full until an entry expires. In-flight entries never expire or get evicted | Each attempt `dedup_window_secs` (300) after it was made, whatever Zebra answered. The list holds `dedup_capacity` (256) entries, oldest out first |
| When used up | Refused as `transaction` | `unverified_limit` in `submit_gate_rejected_total` |

Ingress hashes a body on its bounded blocking pool before parsing. A previously sent
identical unreadable body skips parsing, Equihash and segmentation. A different body
must still be parsed before the unreadable-body budget applies: rejecting it by header
alone could suppress a valid copy. Thus this budget does not bound that parsing work.
An identical copy arriving while a send is in flight can be refused; if the send fails,
only a subsequent delivery retries it. A full global table can temporarily block new
unreadable bodies across headers; strictly validated blocks remain outside this budget.

A sidecar's budget is shared by every sender. Raising a budget buys room at the cost
of more unchecked work: at ingress one raw send of up to 2 MB per body, at the sidecar
what the next paragraph describes.

**Delivery.** A second body of one header does not cross the relay. Object ids come
from the header, so the relay delivers whichever body it saw first. A forged body that
reaches the mesh first therefore stops the real one on that path, whatever the budgets
say, until the upstream delivery race in #130 is fixed. Zebra still gets the block over
P2P.

**Waiting.** The receive task hands each unreadable block to a task of its own and
keeps reading, and the gate lock is held only to reserve an attempt and to record the
result. So an attempt waiting on Zebra holds up nothing else on that sidecar, valid
blocks included. A second copy of the same bytes is refused as a duplicate while the
first is out, and a different body of the same block runs alongside it, since it may
be the real one.

The sidecar records the block only once Zebra accepts it or answers `duplicate`. A dry
run, a rejection, an RPC error, a timeout or cancellation records nothing, so the next
copy is tried.

`unreadable_submit_budget_secs` under `[submit_gate]`, default 10, bounds one attempt's
async waits together: the parent lookup, the gate, `submitblock` and the lookup after a
rejection. It is not a wall-clock limit on the attempt: a timer cannot interrupt the
synchronous Equihash check, which can run past it, and that CPU time is unmeasured. Each
RPC also keeps its own 30 second limit, so a budget above that is not reached by one
call. When the budget runs out the attempt counts as failed, though Zebra may still
finish the block; the next copy then gets `duplicate`. At most
`unreadable_attempts_per_block` attempts run at once across all blocks, and more are
refused as `unverified_limit`. The default budget has not been checked against how
long Zebra takes to verify a large block.

The strict path is unchanged: it validates first, and then holds the gate lock and the
receive task through its own Zebra calls.

The Equihash check runs on the blocking pool under the parse permit at ingress, and on
the attempt's own task at the sidecar, where it occupies an async worker while it runs.
Its cost has not been measured on either.

The bypass does not cover the pool gateway's own validator, which refuses an unknown
transaction version before calling Zebra.

Nothing here is an alert until a rule exists. Rules to add, with a collector on both
textfiles:

```text
# A body the reader could not read. Investigate; it can also be junk from a peer.
increase(sovright_p2p_ingress_block_body_rejected_total{reason=~"transaction|trailing_bytes"}[15m]) > 0
increase(sovright_relay_sidecar_relay_block_body_rejected_total{reason=~"transaction|trailing_bytes"}[15m]) > 0

# A body went on without the Merkle and duplicate checks.
increase(sovright_p2p_ingress_block_body_unverified_forwarded_total[15m]) > 0
increase(sovright_relay_sidecar_relay_block_body_unverified_total[15m]) > 0

# The bypass was left on.
sovright_p2p_ingress_unreadable_block_forward_enabled == 1
sovright_relay_sidecar_unreadable_block_submit_enabled == 1
```

Also alert on a stale textfile, or these rules go quiet with the collector.

To decide whether to turn it on, take `consensus_hash` from `p2p_block_body_rejected`
and ask whether Zebra accepted that block. A hash on chain is only a lead, because a bad
body can carry a real header. It was a false rejection only if Zebra accepted the same
bytes. Turn on the sidecar first, then ingress, and turn both off once a reader fix
ships. Each forward is logged as `p2p_block_unverified_forwarded`, and each sidecar
attempt as a warning. Both list `checks_run` (`size`, `header`, `proof_of_work`) and
`checks_skipped` (`merkle`, `duplicate_txid`). A repeat among the transactions read
before the failure is refused, but that does not cover the body, so `duplicate_txid`
is listed as skipped.

With `SOVRIGHT_P2P_PEER_SCORING_ENABLED`, a refused body costs the peer
`SOVRIGHT_P2P_PEER_SCORE_ERROR`, except for those two reasons. Only a block that is
validated and sent on earns the delivery rewards: a deduplicated copy earns and
costs nothing.

## Inventory limits

Inventory request bookkeeping is bounded per peer connection. These optional
environment variables control the limits:

| Variable | Default | Meaning |
| --- | --- | --- |
| `SOVRIGHT_P2P_MAX_PENDING_BLOCKS` | `128` | Outstanding block requests per peer |
| `SOVRIGHT_P2P_MAX_PENDING_TXS` | `1024` | Outstanding transaction requests per peer |
| `SOVRIGHT_P2P_RECENT_INVENTORY_ENTRIES` | `4096` | Entries in each recent block-announcement, completed-block, and completed-transaction cache |
| `SOVRIGHT_P2P_REQUEST_TIMEOUT_SECS` | `30` | Response deadline, from 1 to 3600 seconds |

The existing `SOVRIGHT_P2P_TX_REQUEST_LIMIT_PER_INV` (default `256`) also limits
transaction requests from an individual inventory message. A zero pending limit
disables requests of that type; zero recent entries disables recent deduplication.
Outstanding requests remain deduplicated regardless of the recent-cache size.

When a request window is full, additional inventories are dropped without a retry
backlog. A later announcement may be requested after capacity becomes available.
Matching responses, `notfound`, expiry, and connection teardown free outstanding
request state. Expired and not-found items may be retried; completed items remain
deduplicated until evicted from the bounded recent cache. Duplicate announcements
do not extend response deadlines. Block announcement scoring remains independent
of request capacity. Transaction cache identities continue to come from received
payloads rather than request order.

### NU8 readiness

NU8 (Zakura 1.9.2 and later) uses consensus branch ID `0x42e13092` and adds
ZIP 248 v7 transactions (version group ID `0x8787A320`). It activates on
Testnet at height 4,726,000 and on Mainnet at height 3,685,000. The parser is
pinned to `zcash_primitives =0.32.0-pre.1`, `zcash_protocol =0.12.0` and
`zcash_encoding =0.6.0`; `zcash_protocol 0.12.0` is the first release that
schedules the Mainnet height. Their v7 txids and authorizing data commitments match Zakura's
known-answer vectors, including post-quantum transparent inputs and outputs and
a v7 coinbase (`crates/sovright-relay/tests/fixtures/zakura_v7_vectors.json`).

- **Wtxids:** v7 transactions get a relay wtxid (txid || auth digest), so they
  enter the cache and compact-block path like v5 and v6.
- **Fees:** v7 transactions carry no `fee_fields`. Their fee depends on value
  pool deltas, post-quantum outputs and ZIP 233 burns, which this parser does
  not yet total.
- **Coinbase tag:** a v7 coinbase has no coinbase input. The tag is its
  `coinbaseData`, read whole. A miner paid only to a post-quantum receiver has
  no legacy transparent script, so `miner_script` names the largest legacy
  output, if any.
- **Protocol version:** testnet advertises `170200` and mainnet `170210`, which
  Zakura requires from NU8 activation (ZIP 204) and uses to refuse older
  remotes after it.
- **Peer floor before activation:** the relay, tx-feed and observation paths
  refuse peers below the advertised version, so mainnet now needs `170210`
  peers. Until NU8 activates, peers that have not upgraded still advertise
  `170190`. To keep them, set `SOVRIGHT_P2P_FORWARDING_MIN_PEER_VERSION=170190`
  and remove it after height 3,685,000.

### NU7 candidate compatibility

Before NU8, the mainnet ingress advertised protocol `170190` (ZIP 259). The transaction
parser is pinned to `zcash_primitives =0.31.0-pre.0` and
`zcash_protocol =0.11.0-pre.0`: the previous 0.10.x protocol dependency does not
recognize finalized NU7 branch ID `0x77190AD9`. Bumping only the advertised
version would leave NU7 transactions absent from the cache/compact path.

The NU7 parser regression fixtures establish structural decoding, not valid
proofs, signatures, or consensus acceptance. The v6 fixture changes a public
NU6.3 transaction's branch ID and therefore invalidates its original signatures;
the v5 fixture is an empty structural transaction. The historical v5/v6 digest
oracle tests remain in place. Eight additional transparent-only cases compare
v5/v6 txid and auth digests with a standalone Python implementation of ZIP 244
and ZIP 229. They cover NU7/NU6.3 branch separation, authorization-script changes,
and wire/display byte order. The generator uses only Python's standard library;
it does not derive expected values from the Rust parser. Reproduce the fixture:

```sh
python3 crates/sovright-p2p-ingress/tests/fixtures/generate_nu7_digests.py
cargo test -p sovright-p2p-ingress --locked nu7_transparent_digests_match_independent_reference
```

These synthetic spends have no real UTXO or valid signature and no shielded
bundles. Before deployment, qualify real NU7 transactions and blocks, shielded
digest agreement, full reconstruction/submission, and the exact prerelease
dependency build on testnet or an isolated network.

Set `SOVRIGHT_P2P_NETWORK=mainnet` (the default) or `testnet`. This selects
network magic, the default peer port (8233/18233), and advertised protocol
version (170210/170200). Unknown values fail startup. No arbitrary protocol
version override is supported.

Testnet is currently **observation-only**. It has no implicit DNS seeds; provide
explicit testnet peers or seeds. Relay peers, transaction-feed output, and the
submitblock RPC are rejected in testnet mode. Caches remain process-local and
all structured events carry `network`. Use a separate process and event-log
path, and keep that path out of mainnet collector inputs. Existing consumers
are not automatically made network-aware by the additional field.

```sh
SOVRIGHT_P2P_NETWORK=testnet \
SOVRIGHT_P2P_PEERS=127.0.0.1:18233 \
SOVRIGHT_P2P_EVENT_LOG=/tmp/sovright-testnet-observations.jsonl \
SOVRIGHT_P2P_PEER_RUNTIME_SECS=30 \
cargo run -p sovright-p2p-ingress --locked
```

Use an isolated testnet node for this example. A configured nonstandard port
still uses the selected network's magic; a wrong-network response fails framing.
Peer admission depends on the actual output path. A session with a relay bridge
or transaction feed requires the selected network's NU7 protocol floor from
startup. An observation-only session, with neither output, accepts `170120` and
newer. Testnet configuration currently prevents enabling either output.

The forwarding floor stays fixed before, during, and after activation, including
reorgs; neither peer-supplied height nor a calendar date can lower it. Existing
connections cannot renegotiate VERSION, and application messages are rejected
until VERSION admission and VERACK finish. Deploying this candidate restarts
connections under the new policy. This intentionally reduces the available
pre-activation peer pool; qualify peer diversity and freshness before rollout.
A claimed version is not proof of correct consensus behavior: full-node
validation and NU7 block/submission qualification remain required.

## Passive inclusion observations

The observation stream is disabled unless `SOVRIGHT_P2P_OBSERVATION_LOG` names a
file. It is separate from the existing operational event log and contains no
peer IP addresses. Supply a stable, independently configured sensor identity.
Events carry the configured `SOVRIGHT_P2P_NETWORK` (`mainnet` by default).

```sh
mkdir -p /tmp/ingress-observations
SOVRIGHT_P2P_OBSERVATION_LOG=/tmp/ingress-observations/mainnet.jsonl \
SOVRIGHT_P2P_OBSERVATION_SENSOR_ID=ingress-region-1 \
SOVRIGHT_P2P_TX_CACHE_ENABLED=true \
RUST_LOG=info cargo run -p sovright-p2p-ingress --locked
```

Observation mode sets the handshake transaction relay flag and, like the relay
and tx-feed paths, refuses peers below the network's protocol version (170210 on
mainnet). Announcements are recorded before fetch selection, even when caching
and transaction forwarding are disabled, within per-connection budgets: block
announcements once each, a burst of 2 then one per 20 s; transaction
announcements a burst of 256 then 20 per second. Skipped entries are counted in
the heartbeat's `capped_inventory`.

A delivered block is observed only if its header carries a valid Equihash
solution, its hash meets its stated target, that target is within the network's
pow limit, and its stated difficulty is at least a quarter of the hardest of the
last 64 accepted headers (the first header after start sets the reference). This
is header proof of work, not block validation. A requested block that expires,
comes back `notfound`, or arrives with an invalid header counts as undelivered;
two undelivered blocks disconnect the peer, since each such hash would hold the
collector in an unresolved chain transition. A valid delivery of a requested
block, including one that arrives after its request expired, resets the count.
The count is checked after each message, so a silent peer is dropped by the 90 s
read timeout. Observation mode does not itself enable
transaction fetches: enable the existing transaction cache or feed to acquire
payloads needed for forecasting. Existing per-inventory fetch limits still apply.

Optional bounds (defaults shown):

```text
SOVRIGHT_P2P_OBSERVATION_QUEUE_CAPACITY=4096
SOVRIGHT_P2P_OBSERVATION_MAX_BYTES=67108864
SOVRIGHT_P2P_OBSERVATION_MAX_FILES=8
SOVRIGHT_P2P_OBSERVATION_HEARTBEAT_MS=5000
SOVRIGHT_P2P_OBSERVATION_PAYLOAD_STALE_MS=600000
SOVRIGHT_P2P_OBSERVATION_TX_PAYLOAD_STALE_MS=1800000
```

`MAX_FILES` includes the current file; archives are `mainnet.jsonl.1` (newest)
through `.7`. Use a dedicated path and one process per path. The writer owns this
numeric archive namespace and removes older archives when retention shrinks;
existing files larger than the configured byte bound are discarded. Records are
never split during rotation, and no record exceeds 4 MiB. Configuration rejects
blank/control-character sensor IDs, zero bounds, excessive queue/file counts,
and heartbeat intervals outside 1 ms through 1 hour, and payload stale windows
(both) outside 1 ms through 24 hours. File size is at least 4096
bytes. The worker uses a bounded channel and never waits for file I/O on peer
tasks. Source sequence allocation and enqueue are serialized in a short critical
section so concurrent peers and heartbeats preserve order.

The JSONL v1 stream emits `tx_seen`, `block_seen` and `sensor_heartbeat`, with
`schema_version`, `network`, stable `sensor_id`, per-start `boot_id`, `sequence`,
wall-clock `observed_at_ms` and process-relative `monotonic_ms`. Message timestamps
are captured before inventory parsing or payload/cache work. Identifiers use
lowercase, 64-character display hex; transaction ID and authorization digest are
separate fields. Valid v5/v6 payloads include derived IDs, `tx_version`,
`expiry_height`, `size_bytes` and a structural `action_count`: transparent inputs
plus outputs, Sapling spends plus outputs, Orchard actions and Ironwood actions.
This count is not ZIP-317 logical actions or a fee measurement. Malformed,
trailing-byte and unsupported payloads produce no payload observation.

Heartbeats report handshaken active peers, health, cumulative drops and
`clock_uncertainty_ms:null`. `healthy` is false when:

- the writer has failed;
- no requested transaction or block payload has arrived within
  `SOVRIGHT_P2P_OBSERVATION_PAYLOAD_STALE_MS` (default 10 minutes, 24 blocks at
  the 25 s NU7 spacing), including before the first one after start; or
- transaction fetch is enabled (cache or feed) and no requested transaction has
  decoded within `SOVRIGHT_P2P_OBSERVATION_TX_PAYLOAD_STALE_MS` (default 30
  minutes), so arriving blocks cannot mask broken transaction decoding.

Announcements and unsolicited payloads are recorded but do not refresh health,
and a block payload is recorded only if its header passes the check above.
Heartbeats also carry `payload_stale`, `last_payload_age_ms`, `tx_payload_stale`
and `last_tx_payload_age_ms` (ages are null until the first payload). A stale
sensor keeps writing every event; only a writer failure stops the stream. The
last eighth of the queue (at least 1, at most 64 slots) is reserved for
heartbeats, so the queue capacity must be at least 2. Clock quality is unknown, so consumers must disable
cross-sensor source-time spread. A heartbeat alone does not establish gossip
coverage. Queue overflow increments drop totals and leaves detectable sequence
gaps. Writer errors stop the observation worker, mark it unhealthy and emit an
operational error; subsequent observations are dropped. These failures do not
return errors to or disconnect P2P peers. Missing heartbeats must make downstream
coverage stale. Restart after fixing the output path to begin a new boot epoch.

This is best-effort telemetry: there is no fsync or durable shutdown guarantee,
and rotation bounds retained history. Collector ingestion must supply
`collector_received_at_ms`; offline replay requires collected availability times.
The ingress does not emit validated blocks or canonical chain tips.

## Zakura native source (experimental)

An optional second block source takes new-tip announcements from Zakura native
P2P peers (Zakura 1.9.2 and later, including the NU8 release 1.10.0) and hands
the bodies to the same relay bridge as the legacy peers. It
sits behind the `zakura-native` Cargo feature, which is off by default and needs
Rust 1.97 or newer; it was verified on 1.98.1. The Docker images build with Rust
1.91 and do not include it.

```sh
cargo run -p sovright-p2p-ingress --features zakura-native --locked
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `SOVRIGHT_P2P_ZAKURA_ENABLED` | `false` | Turns the source on. In a build without the feature, or with `SOVRIGHT_P2P_NETWORK=testnet`, `true` fails startup |
| `SOVRIGHT_P2P_ZAKURA_BOOTSTRAP_PEERS` | required | Comma-separated native peers, as `node_id@ip:port`. Every entry must parse the way `zakura-network` reads it, or startup fails |
| `SOVRIGHT_P2P_ZAKURA_IDENTITY_DIR` | required | Directory for this source's native node key. Never a real node's identity directory |
| `SOVRIGHT_P2P_ZAKURA_LISTEN_ADDR` | `0.0.0.0:0` | UDP address the native endpoint binds |
| `SOVRIGHT_P2P_ZAKURA_ADVERT_QUEUE` | `64` | Announcements waiting for a fetch, 1 to 4096. Further ones are dropped |
| `SOVRIGHT_P2P_ZAKURA_MAX_CONCURRENT_FETCHES` | `4` | Body requests running at once, 1 to 32 |
| `SOVRIGHT_P2P_ZAKURA_FETCH_TIMEOUT_SECS` | `40` | Time for one body request, 1 to 120 |

### Failures

An enabled source is a required part of the daemon:

- Startup fails before anything runs if the build lacks the feature, the network
  is not mainnet, a bootstrap peer does not parse, or there are no relay peers
  and auth key.
- The native endpoint starts in its own task, so the legacy peers connect without
  waiting for it. If the start fails, or takes longer than 30 seconds, the
  daemon exits with an error.
- If the native fetcher or forwarder ends while the source runs, a panic
  included, the daemon exits with an error. Nothing restarts them.
- Errors for single blocks (a failed fetch, a refused body, a relay send error)
  are logged and leave the daemon running, as for legacy peers.
- When the legacy peers end, the daemon exits as before and stops the native
  source on the way; that stop is not reported as a native failure.

An identity directory that cannot hold the node key fails the start; the source
does not fall back to a new key on each start.

### How it behaves

- It is a native endpoint with no chain state and no discovery. It runs only
  Zakura's block-sync stream (stream 6), as a client, and dials and redials only
  the bootstrap peers; any native peer may still connect to it.
- Zakura 1.9.2 removed legacy gossip, so blocks are no longer announced by hash.
  A Zakura node sends each block-sync peer a `Status` with the highest block it
  can serve when the session opens and within about a second of each new tip.
  The source takes a `Status` that raises a peer's tip, the first one on a
  session included, as an announcement of that hash at that height.
- The body is requested from the announcing peer only, with one `GetBlocks` for
  that height, and must hash to the announced hash. Other peers are not asked;
  their own announcements of the tip lead to their own fetches. The bytes
  forwarded are the bytes the peer sent, once they decode to the announced block.
- The source sends no `Status` of its own, so Zakura nodes never ask it for
  blocks; a `GetBlocks` that comes anyway is answered `RangeUnavailable`. A peer
  that sends an undecodable frame, a block nobody asked for or the end of a range
  nobody asked for is disconnected.
- The forward takes the legacy path: the same body checks, parse permits and
  dedup state. Events name the peer `zakura-native`; their `hash` and
  `consensus_hash` fields mean what they mean for legacy blocks.
- An announcement is skipped, without a fetch, when its hash is already being
  fetched or forwarded, when the block was delivered recently (below), or when
  its peer already has a block in progress. A failed fetch or forward frees the
  hash and the peer for the next announcement.

### Bounds

With `N` = `SOVRIGHT_P2P_ZAKURA_MAX_CONCURRENT_FETCHES`:

| What | Limit | Where it is enforced |
| --- | --- | --- |
| Announcements waiting | `SOVRIGHT_P2P_ZAKURA_ADVERT_QUEUE` | The queue between the endpoint and the fetcher; a full queue drops |
| Blocks in progress per peer | 1 | The fetcher, before it waits for anything; a busy peer's announcement is skipped at once |
| Body requests at once | `N` | Fetch permits, held only while the request runs |
| Bodies held at once | `2 × N` | Body slots, taken before the request and given back when the forwarder is done with the body. They cover bodies being fetched, fetched bodies waiting in the channel and the one being forwarded. A cancelled or failed fetch or forward gives its slot back |
| Size of one held body | 2,000,000 bytes | Checked after the fetch, on the bytes the peer sent. A larger body is dropped as a failed fetch. Stream 6 itself caps a frame at 3 MiB |

The size check runs after the source has copied the bytes out of the frame and
decoded the block to check its hash, so those copies exist briefly before it;
the bridge also copies a body while preparing it. The table bounds the bodies the source holds,
not the process's total memory.

When every body slot or fetch permit is taken, the fetcher waits and the
announcement queue fills. One peer cannot cause that, but many peer identities
can.

### Delivered blocks

After a forward, a block is remembered as delivered if the bridge now holds its
own forward record for the header. The bridge writes that record only for a
body that passed its checks and whose send finished, from either source. So a
refused body, a failed or cancelled send, and a body sent under the emergency
bypass leave nothing to remember, even when the bridge reports a repeat of the
bypassed body as `deduplicated`.

- At most 64 blocks are remembered, each for 30 seconds from the bridge's
  record time. These are starting values matching the bridge's default dedup
  ring, not values tuned in production.
- A repeated announcement does not extend an entry.
- An entry counts only while the bridge still holds the same record, so a shorter
  bridge window, or the bridge's ring pushing the record out, ends it too.
- The bridge record is local state: it does not mean a relay peer received the
  block or a node accepted it.

### Known costs and limits

- **Repeated fetches.** A block announced again after its 30 seconds, or after
  the bridge dropped its record, is fetched again in full. So is a block no
  forward recorded, such as one whose forward failed. Since a peer announces
  only a raised tip, one peer can make the source fetch at most once per new
  tip height it claims; one block at a time per peer limits how fast, not how
  often.
- **Head-of-line.** The forwarder handles one body at a time. A body waiting
  behind a legacy copy of the same block, or behind the bridge's one P2P parse
  permit, holds back the next one.
- **Log volume.** Each failed fetch logs a warning, so a peer that announces
  blocks nobody serves raises one warning per failed fetch.
- **Legacy peers decide the process lifetime.** When no legacy peer task is left
  and none can start, the daemon exits with an error as before, even while the
  native source still works.
- **Shutdown.** The daemon stops the fetcher and the forwarder, waits for them,
  and calls `ZakuraEndpoint::shutdown`. That stops the dials, closes the native
  connections and stops accepting new ones. The per-session readers are not
  awaited; they end with their sessions or when the process exits. A start still
  in progress is aborted.
- **Endpoint internals.** Only the fetcher and the forwarder are watched. The
  endpoint's own tasks give no signal if they stop.
- **Compatibility.** Tested on loopback only: against fake native peers on the
  published `zakura-network` 20.1.0 transport, and against that crate's own
  header-sync and block-sync reactors (its test kit), which is the stream-6
  server a Zakura 1.10.0 node runs. It has not been run against a live
  `zakurad` node.
