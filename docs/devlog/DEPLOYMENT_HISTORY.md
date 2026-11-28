# Deployment Guide

> ## ⚠️ No sane or rational human should ever run this software.
>
> That is not a liability disclaimer; it is the project's own considered
> deployment advice. This is a Bitcoin node whose every line of assembly was
> written by an AI, audited by no independent human, exposed to an adversarial
> peer-to-peer network, and developed at a pace that has found **fifty-odd
> production/consensus incidents** so far (`LOG.md` #1–#50+, plus the
> 2026-08-27 mempool freeze at exactly 4096 — each root-caused and fixed,
> which is the good news; each *existing in production first*, which is the
> honest news). It has diverged from Bitcoin Core's consensus in the
> false-ACCEPT direction before, in ways no chain replay could detect
> (`README.md`, the SETcc incident). It can wedge, corrupt its own metadata,
> or follow the wrong chain, and its recovery paths — good as they have proven
> to be — exist because all of those things have actually happened.
>
> Run it only if you are studying it, on a machine you can afford to lose,
> with no funds anywhere near it. If you want a Bitcoin node, run
> [Bitcoin Core](https://bitcoincore.org).

Everything below assumes you have read the warning and are proceeding as a
researcher, not an operator.

## What you are deploying

One binary, `asm/daemon/bitcoind`, running as a fork-model daemon:

- a **parent** that accepts inbound peers (forking one serve child per
  connection) and runs the embedded JSON-RPC server on its own thread;
- a forked **download worker** that owns the outbound peer legs, block
  download/keep-up, UTXO application, and the reorg machinery;
- shared state bridged across the fork boundary by `MAP_SHARED` regions
  allocated before it: the live-status/RPC-submission block, the mempool and
  its fee-policy registry (mutated under a `PTHREAD_PROCESS_SHARED` lock),
  and (since 2026-08-30) the peer misbehaviour scores — those must be shared,
  because the serve loop that detects violations runs in a forked child and a
  process-local table could never accumulate across connections;
- a **ZMQ servicing thread** in the download worker, when a publisher is
  configured, so subscriber accepts and subscription frames never run on the
  block-download path.

Everything lives in one datadir: the block archive (`blk*.dat` + positional
`index.dat`), `headers.dat`, `chainwork.dat`, the LSM UTXO store
(`utxo.dat` WAL, `utxo_run_*.dat`, `utxo_manifest.dat`,
`utxo_applied_height.dat`), `peers.dat`/`peers2.dat`, and optionally a wallet
store — either `bmcwallet.enc` (the encrypted container: 100k-iteration KDF,
AES-256-CBC, key separation) or the older plaintext/`BMCWAL v2` store, plus a
`.txlog` journal.

The wallet **passphrase does not live in the datadir**. See `walletpassfile`
under *Configure*: a datadir backup should never carry the key to the wallet
it also contains.

## Prerequisites

- Linux x86-64 (the assembly is NASM ELF64, System V ABI; nothing else runs).
- `nasm`, `gcc`, `make`, `python3` (build + test harnesses).
- ~1 TB of disk for a full archive + UTXO store, and several GB of RAM
  (the bulk-mode memtable alone is multi-GB during initial sync).
- For any verification work: a synced Bitcoin Core node you trust, reachable
  over RPC. The project calls this "the oracle" and treats every claim as
  unproven until diffed against it. You should too.

## Build

```sh
cd asm
make daemon/bitcoind        # the daemon
make prereq-check           # Makefile hygiene gate
make test                   # the full suite; REAL_EXIT must be 0
```

The full suite is the deployment gate. This project has shipped a red gate to
its main branch exactly once, by chaining git commands after a log `tail`;
the rule since: **read the gate result in one step, act in a separate step**
(`ENGINEERING_RULES.md`).

## Configure

A minimal `config/bitcoin.conf` (path given to the daemon at start):

```ini
# Chain (default main): main | signet | testnet4 | regtest. Anything but
# mainnet runs in a subdirectory of the datadir — see "Regtest" and "Signet"
# below. Legacy testnet3 ("testnet"/"test") is refused, not run.
chain=main
# signetchallenge=<hex>   # a CUSTOM signet. It also determines the network
                          # magic, so a custom signet cannot hear the public
                          # one. Omit for the public signet.

# P2P
listen=1                 # accept inbound peers (fork-per-connection)
port=8332                # P2P listen/dial port; chain default if omitted
                         # (8333 main, 38333 signet, 48333 testnet4,
                         #  18444 regtest — see node_config.c)

# RPC. The COOKIE is the default credential: <datadir>/.cookie is written
# 0600 at start, deleted on shutdown, and bitcoin-cli finds it on its own.
# Do NOT set rpcuser/rpcpassword unless you need a fixed credential -- they
# put a plaintext secret on disk, Core warns against them, and this project
# removed its own after the password reached a public repository.
# For a fixed credential use rpcauth= (salted HMAC), never rpcpassword.
rpcport=8331             # MUST NOT collide with the P2P port (was 8332;
                         # fixed 2026-08-26, commit 6469c2f)

# BIP324 v2 encrypted transport (default 1). Accepts inbound v2 and dials v2
# to peers advertising NODE_P2P_V2; v1 peers are detected in band and are
# unaffected. Set 0 for v1 only.
v2transport=1

# Wallet passphrase, if the wallet is encrypted. Absolute path, OUTSIDE the
# datadir -- a file beside the wallet travels in every backup of it. Refused
# if world-accessible, group-writable, or inside the datadir. Intended shape:
#   sudo install -d -m 0755 /etc/bmc
#   sudo install -o root -g <service-group> -m 0640 secret /etc/bmc/wallet.pass
#walletpassfile=/etc/bmc/wallet.pass

# Mempool (0 = built-in 2 MiB static; >0 mmaps a shared, locked pool)
maxmempool=300
mempoolexpiry=336

# Mempool policy (Core-exposed, defaults == Core's). Since 2026-08-27 the
# pool is byte-budgeted with feerate eviction (TrimToSize) and a dynamic
# mempoolminfee, not "reject when full".
minrelaytxfee=0.00001
incrementalrelayfee=0.00001
limitancestorcount=25
limitancestorsize=101
limitdescendantcount=25
limitdescendantsize=101
mempoolfullrbf=1
```

Notes:

- The RPC server binds `127.0.0.1` only. Do not "fix" that.
- With `maxmempool` set, the mempool is one shared pool across the worker,
  every inbound child, and the parent's RPC — `getrawmempool` on the parent
  reports what the children accepted. With it unset, each process has a
  private 2 MiB pool and the mempool RPCs honestly report an empty one.
- The `[config] mpol` line at boot echoes the resolved policy values; the
  `[config]` block echoes everything else — check it after any config change.
- If `bmcwallet.dat` exists in the datadir, the RPC layer loads it at start
  (passphrase from `BMC_WALLET_PASS` or `<store>.pass`) and the wallet
  methods go live. Absent store: wallet methods report unconfigured. If an
  encrypted store (`bmcwallet.enc`) is present it is adopted **locked** —
  `walletpassphrase` unlocks it for a chosen number of seconds (see
  "Wallet encryption" below).

### Where logs go

Since 2026-08-27 the asm logger writes under the datadir's own `logs/`
subdirectory, and the filename is chain-tagged so an aggregated view can
never confuse chains:

- mainnet → `<datadir>/logs/bitcoind.log`
- regtest → `<datadir>/regtest/logs/bitcoind.regtest.log`

The production node picks up the new path on its next deploy (the one
carrying commit `7acf207` or later). Point your log tail / alerting there.

## Run

Directly:

```sh
asm/daemon/bitcoind serve /path/to/datadir
```

Or as the systemd unit this project actually uses:

```ini
[Unit]
Description=Bitcoin Machine Code Daemon (experimental AI-authored asm node)
After=network-online.target

[Service]
WorkingDirectory=/path/to/repo/asm
ExecStart=/path/to/repo/asm/daemon/bitcoind serve /path/to/datadir
Restart=on-failure
# Give shutdown time: a flush can legitimately run long, and a SIGKILL
# mid-write is exactly how incidents #45 (counter drift) and the original
# resume-REJECT class were born. The daemon honours SIGTERM. (Compaction no
# longer holds shutdown up: it runs in a forked child that is killed on stop;
# its partial output is swept at the next boot and the merge redone.)
TimeoutStopSec=300

[Install]
WantedBy=multi-user.target
```

First start on an empty datadir bootstraps everything itself: DNS-seed peer
discovery, headers-first sync, chunked parallel block download, then a
from-genesis UTXO build with full script verification. Expect **days**, and
expect it to be CPU-bound on signature verification for most of them. The
`[dl] heartbeat:` log line is the pulse: tip height, live peers, live UTXO
count, uptime.

## Deploying a new build

The convention is a dated snapshot per deploy, so a rollback is a file copy
rather than a rebuild:

```sh
cd asm
make -k test 2>&1 | tee /tmp/gate.log; echo "MAKE_EXIT=$?" >> /tmp/gate.log
make gate-log-check LOG=/tmp/gate.log   # the actual gate check -- see below
sudo systemctl stop bmc-bitcoind   # the binary is busy while it runs;
                                   # "Text file busy" means you skipped this
cp -a daemon/bitcoind daemon/bitcoind.deploy-$(date +%Y%m%d)a
sudo systemctl start bmc-bitcoind
```

Roll back by copying the previous `bitcoind.deploy-*` snapshot over
`daemon/bitcoind` and restarting.

**Verify the restart rather than assuming it.** Boot takes a couple of minutes
(archive reload, UTXO load) before the RPC answers. Check, in order:

```sh
systemctl is-active bmc-bitcoind
grep -aE "BIP324|\[rpc\]|encrypted wallet" logs/bitcoind.production.log | tail
ss -ltn | grep -E ":833|:2833"     # P2P, RPC, and any ZMQ endpoints
bitcoin-cli -datadir=... getblockcount
```

The lines worth reading on a fresh boot:

```
[net] BIP324 v2 transport enabled (services=0x809); N of M known peers advertise v2
[rpc] no rpcuser/rpcpassword -- using cookie authentication
[rpc] encrypted wallet adopted and unlocked from the configured passphrase source
[rpc] JSON-RPC server on 127.0.0.1:8331
```

**A green gate is not the same as a green wrapper, and "no failures" is not
the same as "it passed."** Both have burned this project, the second one as
recently as 2026-08-30:

- The *wrapper* trap: backgrounding or piping `make -k test` gives you the
  exit status of the last thing in the pipeline, not make's. Always record
  `MAKE_EXIT` explicitly and read that.
- The *empty gate* trap, which is nastier. A test failing to LINK stops the
  `test:` recipe from running at all, because a prerequisite of it failed. The
  log then contains no `FAIL` lines and no `TESTS FAILED` — for the simple
  reason that no test ever ran. Grepping for failure words cannot tell that
  apart from a clean run: **a log with zero failures is exactly what a gate
  that ran nothing looks like.**

So do not grep. Run:

```sh
make gate-log-check LOG=/path/to/gate.log
```

`scripts/gate_log_audit.py` reads the `test:` recipe, and requires that make
exited 0, that **every** gated test appears in the log as actually executed,
and that no failure or crash markers appear. It reports which tests never ran
by name. Its own correctness is gated by `gate-log-selftest`, which is a
prerequisite of `test:` — it builds synthetic logs with known verdicts,
including the two that matter most: a gate missing exactly one test at the
end, and one missing a test from the middle.

### The three build audits

Each covers a class the other two structurally cannot see. All three run as
prerequisites of `test:`, so they fail in the first seconds of a gate rather
than mid-build.

| audit | the question it answers | what it cannot see |
|---|---|---|
| `prereq-check` | does a recipe use a file the rule never declared as a prerequisite? | a file named in NEITHER the recipe nor the prerequisites |
| `link-check` | does a rule link the file that DEFINES a symbol one of its sources needs? | flags: it compiles with a generic set, not each rule's own |
| `gate-log-check` | did the gate actually run every gated test? | whether a test that ran and printed nothing was meaningful |

`link-check` exists because adding signet hit the same defect four times: a
source grew a dependency on a symbol from another file, and the rules linking
the first were not updated to link the second. Each surfaced only as a link
error in a full gate — minutes to run, and because a failed prerequisite stops
the `test:` recipe entirely, the log holds no `FAIL` lines. It resolves
symbols the way the linker will (compile each source, read `nm`, take each
rule's expanded prerequisites as its link set) and reports what is unresolved
**only when another file in this project defines it**, naming that file. Every
finding therefore reads "add this file to that rule"; libc and pthread are
unresolvable by definition and are skipped.

Its value is that it reports the whole class at once. When `node_config.c`
grew a call into `netperm.c`, it named all **46** affected rules in under a
second, before a gate ran.

Using prerequisites as the link set is sound *because* `prereq-check` enforces
the other direction. The two audits lean on each other deliberately.


**Since 2026-08-31 the unit runs a pinned snapshot, not the tree binary.**
`ExecStart` points at `asm/daemon/bitcoind.live`, a symlink to the current
`bitcoind.deploy-YYYYMMDD<letter>` snapshot. A rebuild in the tree therefore
changes nothing until you relink; a plain `systemctl restart` always boots the
snapshot it booted last time. Deploy = build, snapshot, relink, restart:

```
cd /storage/bitcoinmachinecode/asm
make daemon/bitcoind
cp -a daemon/bitcoind daemon/bitcoind.deploy-$(date +%Y%m%d)x     # pick the next letter
ln -sfn bitcoind.deploy-$(date +%Y%m%d)x daemon/bitcoind.live
sudo systemctl restart bmc-bitcoind
```
Rollback is `ln -sfn <previous snapshot> daemon/bitcoind.live` + restart.

## Operating it

- **Deploy sequence.** The systemd unit executes `asm/daemon/bitcoind` from
  the repo checkout directly, so a deploy is a rebuild + restart — but do it
  in this exact order, which is also how it snapshots a rollback binary:

  ```sh
  cd asm
  git pull
  make daemon/bitcoind          # ld unlinks+recreates the file, so this is
                                # safe while the OLD binary is still running
                                # (the live process keeps the old inode)
  make test                     # gate; read the result in a SEPARATE step
  sudo systemctl stop  bmc-bitcoind
  cp daemon/bitcoind daemon/bitcoind.deploy-$(date +%Y%m%d)<letter>   # snapshot
  sudo systemctl start bmc-bitcoind
  systemctl is-active bmc-bitcoind
  ```

  The snapshot names march a letter per deploy on a given day
  (`…-20260827o`, `p`, `q`, …), doubling after `z` (`aa`, `ab`, …). As of
  2026-08-28 the live binary is **`bitcoind.deploy-20260828af`**; the
  rollback one step back is `…-20260828ae`.

  These snapshots are NOT in git (they are ~31 MB build products, and a
  `git add -A` once swept twenty of them plus a scratch datadir into a
  commit — see `.gitignore`). They live on the host, which is the whole
  point: the rollback path must not depend on the network.

  NOTE ON BOOT TIME from `z` onward: boot now includes a ~60 s
  `[boot] tx-validation snapshot ready (61.49s)` step. That is deliberate --
  the read-only UTXO snapshot moved from per-inbound-connection to once
  pre-fork (see `y`/`z` below), so the cost is paid while the node is
  starting instead of by every peer that connects. A boot that seems to hang
  for a minute there is working as intended; the line is printed when it
  finishes.

  The twelve that changed live behaviour most, newest first:
  - **`af`** (`cab7e75`) — a `getdata` miss is answered with `notfound`
    instead of silence, and BIP157 compact filters are SERVED
    (`getcfilters`/`getcfheaders`/`getcfcheckpt`). Verified on the live
    mainnet node: `notfound` for an unknown txid, and all three filter
    messages answered for a covered height (10.8 KB + 15.6 KB of real
    filters, a 130 B cfheaders, a 12.8 KB cfcheckpt).

    **Operational note this exposed:** the mainnet filter index covers
    heights 0–425,210 of 964,405 — the backfill was never finished, and the
    daemon logs `[bfilter] index at 425211, tip N -- waiting for the backfill
    to close in` on every block. Filters BELOW that height serve; above it we
    correctly answer nothing, because we do not have them. Finishing the
    backfill (`daemon/build_block_filters`) is what makes filter serving
    useful to a light client on the current chain.
  - **`ae`** (`057c87d`) — **this node can serve the blocks it downloads
    again.** The serve path's hash index was built once at boot; new blocks
    are appended by the download WORKER, a different process, so the serve
    parent and its children never learned about them. Every block received
    during a run was a silent `getdata` miss, so the node never helped
    propagate recent blocks — the only propagation that matters.

    It passed the `y`/`z` serving checks because a caught-up node mostly
    answers for HISTORICAL blocks, and those were in the archive at boot.
    Found by `validation/p2p_inbound_probe.py`, which asks as a stranger.

    CONFIRMED on mainnet 2026-08-28: `[hashidx] +1 height(s) now servable
    (through 964405)`, and the live node then served that block — 1,636,818
    bytes — to a probe that asked for it. That is the exact case that
    returned silence before.
  - **`ad`** (`90531b9`) — `addhdkey`, the last wallet refusal. **Carries an
    on-disk format bump**: the wallet record file gains an `hdkey` byte
    (BMCWSCN3 → BMCWSCN4), without which two HD keys resolve to each other's
    addresses.

    That bump is INERT until something writes the file. Formats 2 and 3 still
    read, and `hdkey = 0` is the truth for them rather than a default — they
    predate added keys. Verified on the live node: the wallet's answers
    (`getbalance`, `getwalletinfo`, `gethdkeys`, `listdescriptors`) are
    byte-identical across the restart and `walletscan.dat` is untouched, still
    BMCWSCN2. It is rewritten as v4 only by a rescan or a
    pruned-funds call.

    Also fixes a defect that was never about addhdkey: every xpub this node
    produced carried MAINNET version bytes, so Core rejected them outright on
    regtest and testnet4. Mainnet output is unchanged (verified: still
    `xpub…`).

    Before deploying this one the wallet files were copied to
    `/mnt/archive/bmc-backup/20260828-predeploy-ad/`, which is the right
    reflex for any deploy that can rewrite them.
  - **`ac`** (`ad59611`) — five of the six remaining wallet refusals were not
    actually blocked: `migratewallet` and `createwalletdescriptor` answer
    Core's own verdict for a wallet of this shape, `importprunedfunds` /
    `removeprunedfunds` are real (they import no key material, only the
    knowledge that an output we already own exists), and `setwalletflag`
    implements `avoid_reuse` end to end.

    Verified live: all five answer with Core's exact codes and messages.
    `avoid_reuse` is OFF by default and the flag file does not exist, so the
    production wallet's coin selection is unchanged by this deploy.

    NOTE for operators: `removeprunedfunds` and `importprunedfunds` are the
    first RPCs that WRITE the wallet's record file outside a rescan. They act
    only when called, and `wscan_write` writes its header last, so an
    interrupted call leaves the previous complete record set rather than a
    partial one.
  - **`ab`** (`e9b0d93`) — `getrawtransaction` falls back to the mempool,
    which is Core's order and what its help promises ("by default, this call
    only returns a transaction if it is in the mempool"). Before this it
    consulted only the OFFLINE txid index, so an unconfirmed transaction —
    the common case the call is reached for — came back `-5`, with a message
    about index coverage that was true and beside the point. Found while
    verifying deploy `aa` on the live node.

    Verified live on five real unconfirmed mainnet transactions: each
    returned serialization hashes to the txid that was asked for. The verbose
    form on an unconfirmed transaction carries no `blockhash`,
    `confirmations`, `time`, `blocktime` or `in_active_chain` — an
    unconfirmed transaction is in no block, and filling any of those in
    asserts a confirmation that has not happened. A confirmed transaction
    still carries its block context.
  - **`aa`** (`9404ffb`) — package relay, closed end to end: p2p 1p1c
    relay, BIP431 TRUC/v3, ephemeral dust, `replaced-transactions`, and
    `testmempoolaccept` package mode; plus `exportwatchonlywallet` and the
    bumpfee replaced-by linkage made reachable.

    A POLICY deploy, so the number to watch is the `policy` count in the
    30-second `[tx_accept]` summary — a new rule that is subtly too strict
    shows up there as mainnet transactions this node refuses and the rest of
    the network accepts. Measured over the first ten minutes: 0–2 policy
    rejects per window against 39–81 accepts, versus a baseline of ~5 before
    the deploy. Not over-rejecting.

    New in the heartbeat: a `[txrelay] orphans:` line. Those counters
    existed from the start and NOTHING EVER READ THEM, so a pool silently
    dropping everything looked exactly like a quiet one. First live reading
    was `79 held, 346 parked, 73 resolved, 194 dropped` — the 256-entry pool
    is evicting more than it resolves under real mainnet orphan traffic,
    which is bounded-by-design rather than broken (the network re-announces),
    but it is exactly the kind of thing the line exists to show.

    `1p1c: 0 accepted, 0 failed` at first reading. That path is proven
    against Core on regtest; it had not yet been exercised on mainnet, which
    needs a below-floor parent whose child also reaches us.
  - **`z`** (`1b62d67`) — inbound serving no longer stalls. Every forked
    serve child used to open its own UTXO snapshot (60–83 s) before
    answering anything; now opened once pre-fork and inherited. Measured:
    63 s to serve a block before, under a second after.
  - **`y`** (`392872b`) — the boot hash index was keyed BACKWARDS
    (index.dat holds wire order, the loader reversed it), so the node served
    no block requested by getdata, ever. Verify after any deploy touching
    this: a getdata for a known block must return it promptly.

  - **`x`** (`386dc22`) — `savemempool`/`importmempool` in Core's
    `mempool.dat` format. Verified live: a 284 KB dump of 184 real
    transactions that an independent parser walks to exactly the file
    length. `importmempool` was deliberately NOT run on the live node —
    it would re-submit every transaction through admission for no
    operational reason.

  - **`w`** (`385c9bb`) — `submitpackage` real; `gettxout` answers via the
    download-worker IPC; `getbalance`/`listunspent` answer from the wallet
    rescan. Verified live: `submitpackage` returns Core's `-8` parameter
    errors rather than the old `-1` refusal, and `gettxout` returns a real
    coin whose value and scriptPubKey match the block.
  - **`v`** (`8c19627`) — the `gettxout` IPC and the `connect=` per-peer
    port fix. Before this, `gettxout` answered `null` for every outpoint on
    the live node, which does not mean "unknown" — it means "spent".
  - **`u`** (`d291510`) — **nBits schedule enforcement** (`bad-diffbits`).
    A consensus change: watch the first blocks after this kind of deploy for
    a `bad-diffbits` reject, and roll back to the previous snapshot if one
    appears. None did — 32 blocks applied cleanly on the first run.

  A consensus-affecting deploy earns a look at the log before you walk away;
  the earlier letters (`o`–`t`) were mempool management, wallet encryption
  and chain selection, all of which are inert on mainnet or additive.
- **Never `cp` onto the running binary path** (`cp new daemon/bitcoind` while
  the service runs) — that is `ETXTBSY`. `make`/`ld` is fine because it
  unlinks first; a plain `cp` is not. Stop first, or write to a new name.
- **Never a broad `pkill`.** `pkill -f "bitcoind serve"` once took down
  production AND a benchmark node at the same time (incident #40 /
  `feedback_never_broad_pkill`). Kill by full path or PID only; when in doubt
  check `readlink /proc/<pid>/exe`.
- Old snapshots ARE the rollback: `systemctl stop`, `cp` the chosen
  `bitcoind.deploy-*` over `daemon/bitcoind`, `start`. Keep a few; prune the
  rest.
- **Watch the log, not just the exit code.** The strings worth alerting on:
  `REJECT`, `FATAL`, `DEGRADED`, `ghost-rollback FAILED`, `INCONSISTENT`.
  A `rolled back ghost application` line is *healthy* crash recovery; a
  `ghost-rollback FAILED` line is not.
- **`gettxoutsetinfo` / `scantxoutset` refuse while the set is being
  written.** That is correct behavior, not an error: a set hash over a moving
  datadir is meaningless. Call again in the quiet window between blocks, or
  stop the daemon for an authoritative measurement (that is how the parity
  capstone was run).
- **The standalone verifiers are the instruments of record.**
  `daemon/utxo_setinfo <datadir> --muhash` against a quiesced datadir, diffed
  against your Core oracle's `gettxoutsetinfo muhash <height>`, is the
  strongest statement this software can make about itself. Run it after
  anything eventful.
- **Exercise the reorg path deliberately, because mainnet rarely will.**
  A 1-block mainnet reorg happens every few weeks, so a node can run for
  months with its most destructive code path (disconnect, UTXO rewrite,
  archive truncate, mempool reconcile) never executed on real data.
  `asm/tests/reorg_drill <datadir-COPY> --depth 3` disconnects the last N
  real blocks and reconnects the SAME blocks, requiring the UTXO walk and
  the tip hash to return to exactly their prior values -- a total assertion,
  since the expected end state IS the start state. Build the copy from a
  STOPPED daemon in one pass (index/headers/chainwork, the utxo_* state, the
  undo_<h>.dat files for the depth being drilled, and the blk file holding
  the tip blocks -- typically ~13 GB, not the whole 1.4 TB archive). The
  drill refuses the production datadir by path; do not override that.
- **Never point tools at a datadir a daemon is writing** unless the tool has
  the fingerprint/quiescence discipline (`utxo_setinfo` and the RPC readers
  do; ad-hoc scripts do not).
- **If catch-up wedges on a REJECT at tip+1**: check whether the store tip
  block's prev-hash actually links (incident #46). The linkage gate now
  prevents the known cause, but the remedy pattern is documented in `LOG.md`:
  stop, drop exactly the offending index record
  (`store_truncate_index_only` — the non-monotonic-safe primitive; plain
  `store_truncate_to` will refuse on this archive's layout, by design),
  restart.

## Regtest

Since 2026-08-27 the node runs Core's **regtest** chain, selected by config —
the intended way to test wallet/mining/relay behavior deterministically
against a local Core instead of waiting on mainnet or testnet conditions.

`chain=regtest` (or `regtest=1`) changes the network magic, ports, genesis,
consensus schedule (everything active from height ≤ 1, no PoW retargeting,
150-block halving), address encodings (`bcrt…`, base58 versions 0x6f/0xc4),
and turns DNS seeding off. **State is fully isolated:** regtest lives in
`<datadir>/regtest/` (Core's layout), sharing only `bitcoin.conf` at the
datadir root, so a regtest run can never touch mainnet block/UTXO/wallet
state.

A regtest `bitcoin.conf` connecting to a local Core regtest node:

```ini
chain=regtest
port=18555               # bmc P2P (any free port; 18444 is Core's default)
rpcport=18445            # bmc RPC — NOTE: Core's regtest RPC default is
                         # ALSO 18443/18445-ish; pick non-colliding numbers
rpcuser=bmcreg
rpcpassword=CHANGE_ME
connect=127.0.0.1:18444  # the ONLY peer(s); disables discovery, like Core
```

Bring up a scratch Core regtest oracle alongside it (the project's authorized
oracle pattern — never the production Core):

```sh
CORE=/storage/bitcoin-core-source/build/bin
mkdir -p /storage/core-regtest
cat > /storage/core-regtest/bitcoin.conf <<EOF
regtest=1
[regtest]
port=18444
rpcport=18460            # keep clear of bmc's rpcport AND of 18443/18445
rpcuser=regoracle
rpcpassword=CHANGE_ME
fallbackfee=0.0001
EOF
setsid nohup $CORE/bitcoind -datadir=/storage/core-regtest -daemon=0 \
  > /storage/core-regtest/run.log 2>&1 &

CLI="$CORE/bitcoin-cli -datadir=/storage/core-regtest -rpcport=18460"
$CLI createwallet reg
$CLI generatetoaddress 160 "$($CLI getnewaddress)"   # mine a chain
```

Then start bmc pointed at its own regtest datadir; it syncs from Core in
seconds. Port note learned the hard way: keep bmc's `rpcport`, Core's
`rpcport`, and the P2P ports all distinct — Core's regtest also listens on an
onion-target port in the 18443–18445 range, and a collision shows up as
`bind() failed on port …` in the bmc log.

What this proves (all run 2026-08-27, `test_chainparams` + live diff):
block hashes 0..N byte-identical after syncing Core's chain; `gettxoutsetinfo
muhash` identical; a block built from **bmc's own `getblocktemplate`** is
accepted by Core via `submitblock`; live tip-follow; and a Core wallet tx
reaching bmc's mempool over the wire.

## Signet

`chain=signet` runs Core's public signet. On signet the block **signature** is
the consensus rule in place of meaningful proof of work (BIP325), so a node
that did not check it would accept any block anyone offered.

```ini
chain=signet
# signetchallenge=<hex>   # only for a CUSTOM signet
```

Everything lands under `<datadir>/signet/`, on ports 38333 (P2P) and 38332
(RPC). The lines worth reading at boot:

```
[chain] signet: default challenge (71 bytes), magic 0a 03 cf 40
[boot] signet genesis seeded at height 0
```

The magic is **derived** from the challenge, not configured: the first four
bytes of `sha256d(CompactSize(len) || challenge)`. That is why a custom
signet is isolated automatically — a different challenge is a different magic,
and the two networks cannot talk. Core also drops the minimum-chain-work floor
and the DNS seeds for a custom signet, and so does this node; a mainnet-scale
floor would stall a private network forever.

**Verifying it is actually enforcing.** A node that syncs proves nothing on
its own — an inert check would sync just as happily. The decisive test is to
re-apply the same blocks under a challenge differing by one character:

```sh
# same archive, one hex character changed in signetchallenge
[utxo_live] REJECT h=1: bad-signet-blksig
```

If that does not appear, the check is not running.

## Wallet encryption

If `bmcwallet.dat` is present and plaintext, `encryptwallet "<passphrase>"`
seals its mnemonic at rest (AES-256-CBC under Core's BytesToKeySHA512AES KDF),
removes the plaintext store, writes `bmcwallet.enc`, and leaves the wallet
**locked**. From then on:

- boot adopts the encrypted store locked (the live RPC seed is NULL);
- `walletpassphrase "<passphrase>" <seconds>` unlocks it for that many
  seconds (re-deriving the seed and installing it into the live wallet);
- `walletlock` re-locks immediately; the timer re-locks on expiry;
- `walletpassphrasechange "<old>" "<new>"` re-wraps in place.

Error semantics are Core's exactly (−15 on an unencrypted wallet, −14 wrong
passphrase, −8 usage, −4 not loaded). This is **inert until you run
`encryptwallet`** — an unencrypted node behaves as before. Do not encrypt a
wallet you cannot afford to lock yourself out of; there is no recovery path
without the passphrase, by design.

## What "working" looks like

A healthy steady-state node: heartbeat tip tracking the network within a
block, `peers=8/8`, UTXO applied height equal to the tip, live count within
sight of Core's `txouts` (~165.7M at height ~964k), and an RPC surface that
answers `getblockchaininfo`, `getblocktemplate '{"rules":["segwit"]}'`,
`getmempoolinfo`, and — given patience or a stopped daemon —
`gettxoutsetinfo muhash` with numbers you can diff against Core yourself.

Do that diff. This project's entire epistemology is that a claim without an
oracle comparison is a hope, and that applies to your deployment of it too.

## Catch-up performance (2026-08-31)

Five changes, each benchmarked before/after (numbers in the commit messages
`a9a2709`, `ff11807`, `a499003`, `cff3a38` and the leveled-compaction commit):

| What | Before -> after | Knob |
|---|---|---|
| Compaction I/O buffering | 10.6 s -> 1.7 s per merge of 3M records | -- |
| Parallel download while running | 1903 s -> 245 s to 10k blocks | `bmc.bootcatchup=0` skips only the boot run |
| Background compaction | apply stalled for the whole merge (163-326 s on production) -> never waits | -- |
| Checkpoint batching in catch-up | 46 s -> 17 s (NVMe), 62 s -> 16 s (HDD) for 15k blocks | -- (64 blocks / 2 s far from the tip; per block near it) |
| Leveled compaction | 22.5x -> 5.3x write amplification on a 500 MB set | `bmc.utxocompactthreshold` (default 12) |

Operational notes:

- **Background compaction** forks a child per merge. It appears as a second
  `bitcoind` process with the same command line for the duration; killing it
  is harmless (the merge is redone), but do not run a *second daemon* on the
  datadir -- match processes by `/proc/PID/exe`, not by name, when checking.
  Log lines: `compaction of N run(s) [lo..hi) of M started in background pid P`
  and `background compaction done in Xs: manifest_n A -> B (... flushed
  meanwhile)`. A merge whose result cannot be reconciled is discarded and
  logged; nothing is lost.
- **Checkpoint batching** widens the crash window during catch-up from one
  block to at most 64. Boot recovery rolls the ghost run back from the undo
  files before anything else looks at the set (`RECOVERY: rolled back N ghost
  block(s)`), then re-applies. This is the same path a one-block ghost always
  took; `tests/test_utxo_ckpt_batch` crashes a child mid-batch to prove it.
- **`bmc.utxocompactthreshold`** is the number of runs that triggers a
  compaction (it was parsed and ignored before 2026-08-31). Which runs get
  merged is decided by size ratio: fresh runs fold into a medium one, the base
  is rewritten only when everything above it has grown to a quarter of its
  size. Lowering the threshold makes lookups consult fewer runs at the cost of
  more frequent small merges; the base rewrite cadence does not change.
- Orphan run files (a crash between a merge's publish and its unlink, or an
  abandoned background merge) are swept at boot: `init: swept N orphan
  file(s)`. The sweep refuses to act unless the manifest file matches memory.

## Relay floors, mempool reload and RPC availability (2026-08-31)

- **Relay fee floor follows Core v30.** `minrelaytxfee` and `incrementalrelayfee`
  now default to `0.000001` BTC/kvB (0.1 sat/vB), Core's
  `DEFAULT_MIN_RELAY_TX_FEE{100}`. The old default (1 sat/vB, Core <= v29) made
  this node refuse every transaction its peers relay between 0.1 and 1 sat/vB:
  the parents were rejected on fee, their children arrived as orphans that
  could never resolve, and production logged ~99,000 parked / ~98,300 dropped
  orphans in six hours with only ~1.5 tx/s accepted. Found by feeding a parked
  orphan's chain root (from a Core signet node's mempool) to our
  `testmempoolaccept`: "min relay fee not met" at exactly 0.1 sat/vB. Internally
  the floors are kept in sat/kvB (integer sat/vB could not express 0.1).
- **RPC comes up before the mempool reload.** `mempool.dat` used to be replayed
  before the RPC server started, one transaction per download-worker rotation
  (~2 tx/s): 13 minutes dark for 353 saved transactions on deploy `a`, longer
  on `b`. The worker now services a stream of submissions without returning to
  its rotation between them, and the reload runs after the RPC listener is up
  (`getrawmempool` is briefly partial, as in Core).
- **The reload is order-independent.** The dump is written in pool order, not
  parent-before-child; entries rejected for missing inputs are retried in
  passes until nothing more is admitted (`loaded mempool.dat: ... (N waited
  for a parent, M of them then accepted)`).

## Relay: orphans, confirmed transactions, chain limits (2026-08-31, later)

- **`notfound` clears the request ring.** A parked orphan's parent is requested
  from the announcing peer; if that peer answers `notfound` (Core will not serve
  a transaction it has not announced to us until it is 2 minutes old), the
  parent's txid used to stay in the "recently requested" ring and every later
  announcement of it was ignored -- the child expired. Production after the
  fee-floor fix still showed 6,324 parked / 538 resolved / 5,530 dropped in an
  hour. The ring entry is now dropped on `notfound`; `test_tx_relay` case 12
  replays request -> notfound -> inv -> request again.
- **A request is forgotten after 60 s.** The "recently requested" ring used to
  keep an entry until 4,096 later requests pushed it out (~14 minutes at 5
  tx/s). A getdata whose reply never came -- the leg dropped and re-dialed,
  the peer ignored it -- therefore blocked every later announcement of that
  transaction, and every child announced meanwhile died as an orphan. Entries
  now carry a timestamp and expire after Core's `GETDATA_TX_INTERVAL` (60 s);
  the next announcer is asked. Case 14. The heartbeat gained a second line:
  `orphan drops: N ttl, N evicted, N rejected | parents requested N, notfound
  N, re-requested after timeout N`.
- **Per-peer request tracking** (Core's TxRequestTracker, simplified): every
  announcement remembers up to 4 announcing legs; a request unanswered for 5 s
  is retried on a DIFFERENT leg (an untried announcer first, else any other
  live leg -- any peer serves getdata from its mempool), a `notfound` fails
  over immediately, a dead leg is dropped and the next candidate tried, and an
  entry gives up after 4 requests (a later inv recreates it). Entries clear on
  arrival by both txid and wtxid. Before this, a lost request simply waited up
  to 60 s for the same tx to be announced again -- for a parked orphan's
  parent, usually never. Heartbeat: `retried on another peer N (gave up N, in
  flight N)`. `test_tx_relay` case 16.
- **The orphanage is sized against Core v31's reservations** (404k weight units
  and a 3,000-announcement score per peer): 2,048 slots / 8 MB, up from 256 /
  2 MB, which sat pinned at capacity after every restart and made eviction the
  dominant drop cause once nothing expired by TTL. `getorphantxs` still shows
  at most 256 entries (the shared snapshot's size).
- **The sync pass waits for replies the relay layer is owed.** The relay poll
  waited at most 250 ms for a getdata reply; anything slower sat in the socket
  buffer and the header-sync pass that runs next on the same fd discarded it
  unexamined (`.drain`). Every parent fetched for a parked orphan from a peer
  slower than that was lost -- production 2026-08-31: 822 parents requested,
  65 notfound, 37 resolved. Outstanding requests are now remembered per leg
  (carried into the next poll, expiring after 1.5 s) and the worker skips that
  leg's sync pass while replies are pending; the heartbeat line counts `sync
  passes deferred for pending replies`. Case 15.
- **Recently confirmed transactions are "already known".** Block connect records
  every txid the block carried (64K rolling); a copy arriving over p2p
  afterwards is answered -27 instead of being parked as an orphan and having
  its parents requested. Counted as `already confirmed` in the `[tx_accept]`
  summary line. Case 13.
- **Chain limits follow Core v31.** Core now accepts by *cluster* (64
  transactions / 101 kvB) and keeps `-limitancestorcount` (25) only for wallet
  coin selection. Our defaults for `limitancestorcount`/`limitdescendantcount`
  are 64 so a chain the network relays is not refused at 26. Wide trees are
  admitted slightly more permissively than Core's cluster count (a known gap;
  it affects only this node's own mempool, not consensus).
- **Boot warning "block data is NOT laid out monotonically"** is pre-existing
  and expected on any archive filled by the parallel downloader (chunks land
  out of order in the blk files). It is informational: only archive truncation
  and pruning refuse to run on such a layout. Fixing it means rewriting the
  block files in height order -- a maintenance tool, not a runtime change.

## Genesis coinbase incident (2026-08-31)

Core stores NO chain's genesis coinbase in its chainstate. `genesis_skip.h`
enforced that for mainnet/regtest/testnet4 but predated signet, so a signet
node built by the live catch-up carried the genesis coinbase as a spendable
50 BTC UTXO -- found as "one extra output, exactly 50 BTC" the first time the
whole set was compared against a Core oracle's `gettxoutsetinfo` at an
identical tip. Fixed: signet's hash in the skip list, plus the ACTIVE chain's
derived genesis hash (covers custom signet challenges) checked in the apply
path; `test_chainparams` pins all four. The affected datadir was repaired
surgically with `tests/tool_utxo_del` (appends an ordinary WAL tombstone;
remove `coinstats.dat` alongside so the index re-seeds) and then verified
muhash-identical to the oracle. Mainnet was never affected (its hash was in
the list from the start).

## Policy parity vs Core v30/v31, round two (2026-08-31, later)

Verified live against the local Core v31 node (the operator's Core checkout, mainnet,
txindex): **production's whole UTXO set is muhash-identical to Core at height
964914** -- the first mainnet oracle comparison since 963967.

New policy enforcement (all in the mempool accept path, before script
verification, Core's PreChecks order; `tests/test_policy_v31` and new
`test_mempool_policy` scenarios pin them):

- `MAX_TX_LEGACY_SIGOPS` (2,500, v30) over input scriptSigs + output
  scriptPubKeys ("bad-txns-legacy-sigops");
- `MAX_STANDARD_TX_SIGOPS_COST` (16,000) using the accurate BIP141 walker
  ("bad-txns-too-many-sigops");
- `bytespersigop` (20): fee floors judge a sigop-dense tx at
  max(vsize, sigop_cost x 5) vbytes;
- IsWitnessStandard for P2WSH: <= 100 stack items, <= 80 bytes each,
  witnessScript <= 3,600 ("bad-witness-nonstandard"); tapscript judged
  conservatively (annexed inputs skipped);
- **cluster limits** (v31's too-large-cluster): the connected component a tx
  joins may not exceed 64 transactions / 101 kvB, found by a bounded BFS at
  admission -- catches wide shapes (64 independent parents + one child) that
  ancestor/descendant counts alone admit.

Also: mempool reload orphan tuning (orphan TTL 5 min, per-leg in-flight cap
100), `bitcoin_cli` client timeouts (10 s connect, 60 s read/write), gettxout
retries briefly instead of erroring while the worker is busy, and the per-tx
"reject (policy)" line is muted like the txval one.

**Archive re-layout tool**: `tests/tool_archive_relayout <archive> <out>` reads
index.dat, rewrites every frame in height order (128 MiB rotation), writes a
matching index, verifies every block hash, and leaves the swap to the
operator. Clears the "NOT laid out monotonically" boot warning so truncation
and pruning can run. Run it offline (daemon stopped).

## Log rotation (2026-08-31)

`bmc-logrotate.timer` (systemd, every 15 min) runs logrotate against
`config/logrotate-bmc.conf` -- the repo-tracked config whose `size` value
(2M by default) is THE knob. `copytruncate` keeps systemd's append fd valid;
60 compressed rotations are kept in `logs/`. The 84.7 MB log that prompted
this was rotated on install.

## Datadir layout (2026-08-31): every chain in its own subdirectory

`chainparams_datadir` now returns `<datadir>/<chain>` for EVERY chain --
`data/main/`, `data/signet/`, ... -- instead of Core's mainnet-at-the-root.
No block files live at the datadir top level any more. The daemon's own
leveled log is `<chaindir>/logs/bitcoind.log` (per-chain by location; the old
`.chain.` suffix is gone), and the repo `logs/` directory houses the
service-level logs per chain (`logs/main/bitcoind.production.log`, signet
consoles under `logs/signet/`). Migration for an existing mainnet datadir,
BEFORE first boot of a build with this:

```
systemctl stop bmc-bitcoind
cd /storage/bitcoinmachinecode/data && mkdir -p main && mv $(ls | grep -v '^main$') main/
systemctl start bmc-bitcoind
```
The unit's ExecStart still passes the datadir root; the cookie moves to
`data/main/.cookie` (bitcoin_cli resolves it); log rotation matches
`logs/*/ *.log` via config/logrotate-bmc.conf.

## 2026-08-31 (evening): relay/policy tail + mainnet archive re-layout

Commit `6b1d07c`, full gate green (gate_tail1, 286 tests), deploy `m`.

**Per-peer notfound memory** (`tx_relay.c`): a peer's notfound for a tx is
remembered for 10 minutes (fd + 8-byte txid prefix, 512-slot ring). The
failover picker and the orphan parent fetch skip such peers instead of
re-asking for an answer already given; a fresh announcement from the same
peer is still honoured (a new claim, as in Core). Test: relay case 17.

**Taproot witness standardness now matches Core verbatim** (`tx_accept.c`):
annexed spends are REJECTED (the old code accepted them "conservatively" --
a real accept/reject divergence), an empty control block is refused, and for
tapscript leaves (control[0] & 0xfe == 0xc0) stack items below script+control
are capped at 80 bytes. Key-path spends and non-tapscript leaves are not
judged. Seven new gated cases.

**Cluster measured post-eviction** (`bitcoin_mempool_policy.c`): the 64/101kvB
cluster walk skips members of the RBF eviction set, so a replacement is
judged against the diagram it creates -- thinning a full cluster is no longer
refused for the very size it frees. Gated RBF scenario proves it.

**Testing trap for the suite's okv() macro**: it evaluates its condition
TWICE (printf + count). A call with side effects inside okv() prints "ok"
and still counts a failure -- hoist the call, pass a variable.

**Mainnet archive re-layout**: same height-order rewrite the signet archive
got (tool_archive_relayout), run HOT against the live daemon -- the tool only
reads index-committed frames, so a concurrent append is simply not captured
and the daemon re-fetches the missing tail on its next boot. Scratch on the
same NVMe (`data/main-relayout`, 1.1T); the swap happens inside the deploy-m
stop window; the old blk files are the rollback until the new boot verifies.

## 2026-08-31 (night): anonymity networks live + truthful getnetworkinfo (deploy n)

Tor/I2P/CJDNS were already coded and gated; this round wired production to
the local daemons (onion=127.0.0.1:9050, torcontrol=9051, i2psam=7656,
cjdnsreachable=1) and fixed getnetworkinfo, which hardcoded onion/i2p/cjdns
as unreachable and never listed localaddresses. It now reports the dialer's
real per-network reachability, the onion service hostname and the i2p b32
destination (`06cad5b`). The onion service is ephemeral ADD_ONION with a
persisted key: it exists only while the daemon's tor-control connection is
open, and creating it takes minutes -- early in a boot the loopback 8334
listener plus the established 9051 connection are the evidence, not the log.
cjdroute is hand-run: `sudo cjdroute < /storage/cjdns-rt/cjdroute.conf`.

Console logs are now `logs/<chain>/bitcoin.<chain>.log` for every chain.

## 2026-08-31 (late): quiet-log series (deploys o, p, q)

Three rounds against console-log noise, each gated and deployed alone:
- **o** `69675cf`: the 5-second mutes were metronomes -- steady mainnet churn
  always has a missing-inputs reject in any 5 s window, so "one line per 5 s
  at most" meant one line every 5 s forever. missing-inputs now logs nothing
  per event (the 30 s `tx_accept` summary is the record); policy rejects
  1/min; `sendrawtransaction accepted` 1/5 min.
- **p** `5fd0782`: ZMQ notification ring 16 -> 64 slots (404 KB payload each,
  ~26 MB of the MAP_SHARED block; 256 would be 103 MB) and the overrun report
  at most once a minute -- its total is cumulative anyway. A mempool.dat
  reload still laps the ring (thousands of accepts in seconds while the
  worker is the one accepting); that loss is reported, and matters only to a
  ZMQ subscriber, which must resync via RPC on sequence gaps as with Core.
- **q** `3991c92`: the per-leg `[txrelay:N] +N tx accepted` line (~35/min)
  became one `[txrelay] last 60s` line with the per-leg breakdown.

Result: ~60 lines/min -> ~17 lines/min of real events (heartbeat, summaries,
dial/leg churn, tor/i2p/cjdns state). The `size 2M` rotation now covers
hours instead of minutes.

## 2026-09-05 (evening): deploy a — the audit-closure build, and NET-10 migrating a live address book

`bitcoind.deploy-20260905a`, main @ `9d9e93c`. The node had been running
`deploy-20260904a` for 26 hours: a build that predated CSI-1 (it answered
`gettxoutsetinfo muhash <height>` with the TIP set for a historical query) and
every consensus fix of the 2026-09-05 interpreter review.

What this build carries: IR-1 through IR-14 and IR-17 (two consensus
false-accepts, three valid-block DoS shapes, two policy divergences, a latent
memory-unsafety), IR-5's per-transaction sighash memo, IR-6's handle-based
stack, CSI-1, SCR-9/SCR-10, and NET-10.

**The rollout doubled as NET-10's first real migration.** `peers2.dat` was
`BMCADBK2`, 46,079 records; the writer upgraded it in place on first open.
Measured against a backup taken immediately before
(`/storage/peers2.dat.pre-net10-20260905-2039`):

| | |
|---|---|
| before | 2,211,808 bytes = 46,079 records at 48 B (v2) |
| after | 2,582,064 bytes = 46,108 records at 56 B (v3) |
| header count field | 46,108 — matches the file size exactly |
| marked tried | **4,096** — exactly `AB2_V2_TRIED_HEAD`, the head the dialer already trusted |
| carrying a source netgroup | 1 within the first minutes (gossip is rate-limited to 0.1 addr/s per leg) |

The 29-record difference is gossip the old process accepted between the backup
and the stop. Nothing was lost, and the head that `DL_POOL_V4_WINDOW` depends
on is now protected by a flag rather than by insertion order.

**Verified after restart:** clean stop ("Deactivated successfully", no
timeout), height 965,665 — **the same block as the Core oracle** — with
`headers == blocks` and `initialblockdownload false`; peers climbing from 0 to
4 within a minute; zero FATAL/SEGV/HALTED lines; `NRestarts=0`.

**~~Still true and not fixed here: the node has no inbound P2P listener.~~
CORRECTED, same evening — the claim above was wrong.** The node *was*
listening for inbound the whole time, on `0.0.0.0:8332`. There is no
`data/bitcoin.conf`, but the repo-level fallback `config/bitcoin.conf` — which
both the daemon and `bmc_cli` read — sets `port=8332` and `rpcport=8331`, and
the daemon was using both. What I actually saw was `connections_in 0`, which
means *nobody had dialled in*, not *nothing is listening*; and I read the
`0.0.0.0:8332` line in `ss` as the RPC socket when it was the P2P one. Two
different mistakes pointing the same wrong way. See the entry below.

**Incidental audit resolution.** `docs/releases/2026-09-05-audits-closed.md`
had, at that point, recorded `LimitCORE`/systemd hardening as an operator
attestation not checkable from the tree, because no `.service` unit is in the
repository.
It can be checked from the *host*, and now has been: `systemctl show` reports
`LimitCORE=0`, `NoNewPrivileges=yes`, `ProtectSystem=full`,
`ProtectHome=read-only`, `PrivateTmp=yes` — the base unit's
`LimitCORE=infinity` is overridden by the `50-hardening.conf` drop-in — and
the running process shows `Max core file size 0` in `/proc/<pid>/limits`. The
09-03 audit's closure was correct. The unit remaining outside version control
was noted as the residual; later the same day the operator ruled it a local
artifact, deliberately not vendored, and it is closed by that decision
(`releases/2026-09-05-audits-closed.md`). `docs/OPERATIONS.md`'s reference
unit now carries the hardening block so a node built from the docs gets it.


## 2026-09-05 (later): P2P moved to 8433 — and a correction, plus a config-precedence defect

**The correction first.** The deploy-a entry above said this node had no
inbound P2P listener. That was wrong. `config/bitcoin.conf` (the repo-level
fallback both the daemon and `bmc_cli` consult) sets `port=8332` and
`rpcport=8331`; with no datadir config, the node used them. It had been
listening on `0.0.0.0:8332` for its whole life. The evidence I misread was
`connections_in 0` — which says nobody had dialled in, not that nothing was
listening — and an `ss` line for `0.0.0.0:8332` that I took for the RPC socket
when it was P2P. The same wrong claim went into
`docs/reports/forum_reply_muhash_2026-09-05.bbcode` and is corrected there.

**What was actually done.** `data/bitcoin.conf` now sets `port=8433`,
`rpcport=8331`, `listen=1`. Moving P2P off 8332 is still worth doing — 8332 is
Bitcoin Core's *RPC* port, and running our P2P listener there is confusing to
anyone reading `ss` output, as this episode demonstrates.

**A real defect this surfaced: the daemon and the CLI resolve config
differently.** The first attempt set only `port=` and `listen=`. Then:

* the **daemon**, having found a datadir config, took its own default for
  `rpcport` (8332) rather than the fallback file's 8331;
* the **CLI** (`cli_conf.c`'s `conf_lookup`) resolves *per key*: absent from
  the datadir config, `rpcport` fell back to `config/bitcoin.conf` → 8331.

So the daemon served RPC on 8332 while `bmc_cli` dialled 8331, and the CLI
could not reach its own node without `-rpcport=`. Neither component is wrong
on its own; they simply disagree about what a second config file means. The
workaround is to state `rpcport` explicitly in the datadir config, which the
committed file now does and says why. **The fix is a code change and is not
made here:** the two must agree on precedence, and choosing which semantics
wins (Core merges a single conf with defaults; this tree searches two files)
needs its own change and its own test. Worth filing before someone else loses
an hour to it.

**Verified after the restart:** P2P listening on `0.0.0.0:8433` and
`[::]:8433`; a raw stranger handshake on 8433 returns
`version, wtxidrelay, sendaddrv2, verack`, so inbound genuinely works; RPC
back on `127.0.0.1:8331` with `bmc_cli` needing no flags; height 965,669 —
**the same block as the Core oracle** — `headers == blocks`, `ibd false`;
`NRestarts=0`, no FAILURE/FATAL lines. The v3 address book carries 46,274
records, 4,096 tried, and 154 with a source netgroup attributed since the
upgrade — NET-10's attribution path working in production.


## 2026-09-05 (night): rolled back to 8332, and the config-precedence defect fixed

**Rolled back.** `data/bitcoin.conf` was deleted and the node restarted, so it
is back on the repo-level `config/bitcoin.conf`: **P2P `0.0.0.0:8332` and
`[::]:8332`, RPC `127.0.0.1:8331`** — the arrangement it had before this
evening. Verified: a raw stranger handshake on 8332 returns
`version, wtxidrelay, sendaddrv2, verack`; 8433 is closed; `bmc_cli` needs no
flags; height 965,669 with `headers == blocks` and `ibd false`; `NRestarts=0`,
no FAILURE lines. The 8433 config is kept at
`/storage/bitcoin.conf.8433-rollback-20260905-2126` if it is ever wanted.

**Why the rollback was right, and my 8433 change wrong-headed.** I moved the
listener to avoid a clash with Core. There was no clash to avoid, and the
existing arrangement was already designed around Core:

| | Core (pid 106094) | BMC |
|---|---|---|
| P2P | 8333, bound to sixteen *specific* aliases `127.0.0.1`–`127.0.0.16` | 8332 on `0.0.0.0` + `[::]` |
| RPC | 8335 (`rpcbind=127.0.0.1`) | 8331 |

Core never binds `0.0.0.0`. That is precisely why BMC cannot take
`0.0.0.0:8333` — a wildcard bind collides with any specific bind on the same
port — and why the repo config puts BMC's P2P on 8332. The port sets are
disjoint and always were.

**The defect the episode surfaced is real and is now fixed** (`d0bc1c2`). The
daemon reads exactly ONE config file — `$BITCOIN_CONF`, else
`<datadir>/bitcoin.conf` when readable, else `<datadir>/../config/bitcoin.conf`
— and never merges (`node_config.c`, `node_config_path`), which matches Core.
`cli_conf.c`'s `conf_lookup` resolved *per key* across both, so a datadir
config setting `port` but not `rpcport` left the daemon on its own default
while the CLI still read the repo file's `rpcport`. The CLI now resolves the
file once with the daemon's precedence, with a regression test watched to fail
first.

**What this cost, stated plainly:** three restarts of a production node and two
published claims that were wrong (a listener that was never missing, and a
clash that never existed). The node was never in danger — every restart was
clean and it returned to the tip each time — but the diagnosis should have
started with `ss -ltnp` read carefully and `config/bitcoin.conf` read at all,
before anything was changed.

## 2026-09-06: two things observed on the host while the replay ran

Neither changed the live node. Both are recorded because the next person to
see them should not have to rediscover them.

- **The bench node (`/mnt/2tbssd/bmc-bench`) shut down cleanly at 01:50Z.**
  Its cookie is gone and `mempool.dat` / `fee_estimates.dat` were written
  that minute — the SIGTERM path, not a crash — and the kernel log has no
  OOM or segfault. No console log survived (the harness redirects to a
  `console.log` that is not there), so who sent the signal is unknown; every
  kill this session issued was by the replay's exact process name or pid.
- **The replay's leg to the live node blocked for ten minutes** in the boot
  header fetch (40 silent reads at 15 s), while the live node answers a raw
  `getheaders` probe with 253 headers instantly. Not reproduced. The replay
  now syncs from the Core oracle. The ten-minute tolerance is filed against
  the fetch, not the live node.

## 2026-09-06 (early): the CC-8 replay restarted twice — the interleave, then a CC-5 regression

Not the live node; `/storage/bmc-fullverify` (`assumevalid=0`, one loopback
peer, the Core oracle). Recorded because the second restart found a defect
that would have hit any fresh sync of the live build.

- **04:55Z, restart on `305c1b4`** (the interleave, PR #27) from the
  250,913-block archive, 2h50m into its first download. Clean stop: SIGTERM
  to the parent, worker gone in 3 s, "catch-up done: 240320 new blocks
  written (10172.69s)". Same command, same datadir, previous binary kept as
  `bitcoind.replay.prev-77b6c1f`. The worker applied the 240k-block
  backlog at ~20,000 blocks/s in the early chain, ~500 by height 200k.
- **04:59:38Z, the parallel downloader gave up in 0.3 s.** CC-5's
  four-page hold: "4 full pages and still below -minimumchainwork --
  abandoning this chain", then "archive already complete through 250913",
  "parallel downloader wrote 0 block(s)". The node fell back to its serial
  leg (~110 blocks/s at height ~280k, 60 s re-dial cycles,
  `sync_failing=1`). It kept running while the fix was built.
- **Correction.** The first run's download was the parent's BOOT catch-up
  (the shutdown line: "shutdown requested during the catch-up -- exiting
  before the worker starts"), not the worker's far-behind run as stated
  earlier that hour. The restart went straight to the worker.
- **Restart on the fix** (`4c3e8fc`, hold bounded by memory): see the
  entry that follows.

## 2026-09-06 (05:25–05:33Z): the replay on the CC-5 fix, then `bmc.bootcatchup=0` — the interleave is live

- **05:25Z, restart on `ab7087e`** (PR #28, the hold bounded by memory).
  SIGTERM to the parent; it exited in 2 s but its download worker finished
  its bounded step first and the binary was still busy, so the copy failed
  and the relaunch ran the OLD file — which refused the datadir lock and
  exited ("FATAL: cannot obtain a lock"). Nothing ran twice. The worker
  stopped cleanly at 05:26:38 ("stopping catch-up cleanly after height
  361806, checkpoint persisted"); the copy and launch were redone at
  05:26:53. **Lesson:** wait for the WORKER, not the parent, before
  swapping the binary.
- **The fix, verified live at 05:27:10:** "chain from 127.0.0.1 crossed
  -minimumchainwork -- storing 284 held page(s)" — 568,000 headers held in
  the mapping and released in order; span [369648, 965598]; download at
  8.9 MB/s on the one loopback worker.
- **But "connect deferred (no UTXO engine in this process)":** with the
  gap now visible at boot, the download ran in the parent's boot catch-up
  again, the path that cannot interleave. Exactly the case
  `UTXO_INLINE_BUILD_PERF_SCOPE.md` step 1 documents.
- **05:28Z, restart with `bmc.bootcatchup=0`** in `data/bitcoin.conf`
  (clean stop in 3 s: "shutdown requested during the catch-up -- exiting
  before the worker starts"). Boot: "skipping the boot catch-up; the
  worker's far-behind trigger will run". At 05:32:26 the worker ran the
  parallel downloader from 371,511; its first progress line at 05:32:51:
  `applied=371745 lag=1`. **The UTXO set is connecting one block behind
  the download** — the first time this node has done what step 1 was for.

## 2026-09-08 22:36Z — `deploy-20260908m`: the addrindex boot race (PR #123)

- **Why:** every boot since 17:16Z disabled the live address index
  ("undo has 0 records but the block spends N" at 966097, 966106,
  966110, 966111). `axt_boot` ran before the UTXO engine with the
  archive tip as its target and read undo for blocks the engine had not
  applied yet. Address pages on the facade were off all evening.
- **What:** `cp -a daemon/bmcbitcoind daemon/bmcbitcoind.deploy-20260908m`,
  relink `bmcbitcoind.live`; binary from `617f1154` (main), gate green.
- **Restart:** the operator's (`sudo systemctl restart bmcbitcoind`).
  Expected on the next boot: "[addrindex] LIVE: covered=<applied>
  (backfilled N; the archive is ahead, the rest lands as the engine
  applies it)" and no "boot backfill failed" line.

## 2026-09-08 23:49Z — `deploy-20260908n`: the coinstats history heals itself (PR #125)

- **Why:** the history build died in the 19:05Z OOM and nothing noticed;
  the base is now a separate file the fold worker checks once a heartbeat
  and rebuilds through a supervised child.
- **What:** snapshot from `86d48a66`, relink, `systemctl restart` (the
  operator's sentence, 23:49Z). Boot 2 m 20 s to the fold worker.
- **Verified live at 23:53:51Z:** "[coinstats] repair: history base
  absent -- building rows 0..966124 with 8 worker(s) (pid 1884083,
  attempt 1 of 3)"; the builder discarded the 252 old-layout `csh_*.tmp`
  (209 GB) first; `gettxoutsetinfo muhash 500000` refuses with "the
  history base is being rebuilt (builder pid 1884083, rows 0..966124,
  attempt 1)". Pass 1 at ~1.7k blocks/s per worker.


## 2026-09-18 21:16Z — `deploy-20260918a`: v31.1 RPC parity (PRs #269, #271)

- **Why:** `getpeerinfo` never reported `addrlocal` and omitted
  `last_block`/`last_transaction` at 0 (#269). Against the v31.1 release node
  (RPC 8337), `getdeploymentinfo` lacked taproot and mempool entries lacked
  `bip125-replaceable` while carrying two dev-build-only fields (#271). #270
  (harness) and #266–#268 (archive frontier guard, `+44` position file number)
  ride along; the previous deploy was `deploy-20260916h`.
- **What:** `main` at `323e657b`, full gate green on the merged tree
  (MAKE_EXIT=0). `cp -a daemon/bmcbitcoind daemon/bmcbitcoind.deploy-20260918a`,
  atomic relink of `bmcbitcoind.live`, `sudo systemctl restart bmcbitcoind`.
- **The first start failed, and systemd retried it.** The parent exited at
  21:16:18 while its download worker (pid 24243, SIGTERM forwarded at
  18.850) still held the datadir lock. The new process hit `FATAL: cannot obtain
  a lock` at 21:16:19. `Restart=on-failure` started it again at 21:16:29, and
  that start succeeded. This is the 2026-09-06 lesson again ("wait for the
  WORKER, not the parent"): the service reports stopped before its worker has
  released the lock. Not fixed here.
- **Verified live:**
  - `bmc_build_commit 323e657b`, `dirty false`, at the tip (967,610).
  - The UTXO engine reloaded at 967,610 with `live=165258639`, exactly the
    shutdown's `txouts=`.
  - The mempool reloaded 78,256 of 78,278 saved transactions (21:23:41).
  - `getpeerinfo`: 4 of 6 peers carry `addrlocal` (the other two sent Core's
    empty `addr_recv`), and every entry has both times and both byte maps.
  - The v31.1 field diff now matches on `getdeploymentinfo` and
    `bip125-replaceable`.
- **Still open, found by the same diff:** `chunkweight`/`fees.chunk` are
  missing on every mempool entry that belongs to a multi-transaction cluster
  (71,710 of 79,626); only singletons carry them. Core reports both on every
  entry. This predates the deploy.

## 2026-09-19 11:50Z — `deploy-20260919a`: the 2026-09-19 batches (PRs #273–#280)

- **What:** `main` at `d66005c9`, full gate green on the merged tree (MAKE_EXIT=0,
  all six new suites ran). Binary and all five index helpers from the same build.
  `cp -a`, atomic relink of `bmcbitcoind.live`, then `systemctl stop`, a wait until no
  process ran the old binary, and `systemctl start`. The old build stopped in under
  1 s with nothing left over. The new one started first time (`NRestarts=0`) and
  answered RPC 102 s later.
- **Config, same step** (backup `bitcoin.conf.bak-20260919-deploy`): `txindex=1` and
  `txospenderindex=1`. #275 gates each index on its key and production had neither
  line, though the Esplora facade serves /tx and outspends from both.
  `zmqpubsequence=tcp://127.0.0.1:28334`, which #278 implemented.
- **Verified live:**
  - `bmc_build_commit d66005c9`, not dirty, at the tip (967,700); all five indexes synced.
  - `getzmqnotifications`: five topics, hwm 1000 each.
  - The index tails resumed from their runs: txindex base 964,174, txospender base
    966,038.
  - No false "not a usable number" warnings (#274).
  - RPC: uptime 2 ms, getblockcount 1 ms, getblockchaininfo 1 ms, getindexinfo
    18 ms. getchaintxstats took 22.9 s on its first call (a cold build of the
    per-height array) and 1 ms after that (#280).
  - `getrawmempool false true` returns `mempool_sequence`.
  - getpeerinfo: 5 of 6 peers carry addrlocal, every entry has
    last_block/last_transaction, and all 6 show bytessent > 0.
  - A real libzmq subscriber on all three sockets got a 1,532,344-byte rawblock
    whose header hash equals its hashblock (#274; before this, rawblock was never
    delivered), and a `sequence` stream of A 721 / R 4 / C 1 with 0 per-topic gaps.
- **Found:** `[zmq] notification ring overrun: N transaction(s) not published`.
  Mempool accepts that never reach hashtx/rawtx/sequence. This predates the deploy:
  the old build logged 77,683 since 01:05, a few at a time in steady state. The new
  one dropped 56,243 during the boot reload of mempool.dat, when 78k transactions
  enter at once.

## 2026-09-19 13:46Z — `deploy-20260919b`: ZMQ notifications no longer lost (PR #283)

- **What:** `main` at `e8152f88`, full gate green (MAKE_EXIT=0).
  Stop, wait for every old process, start. `NRestarts=0`.
- **The first production stop under #276/#279's shutdown code.** The fold worker
  stopped cleanly ("coinstats.dat through height 967712"). The parent saw the
  worker still holding the lock on its way out, waited 0.1 s for its exit, and
  only then released it.
- **Verified live:** a real libzmq subscriber, connected through the
  mempool.dat reload (72,366 transactions), received 74,280 `hashtx` and
  74,280 `sequence` A events: the same set, 0 gaps, and 0 "ring overrun" lines.
  The previous build had dropped 56,243 notifications during the same kind of
  reload.
- Timed to land before run 27 ended, so the restart fell on run 27's last minutes
  and not on the Core rerun's first.

## 2026-09-19 18:55Z — `deploy-20260919c`: log literal lengths (PR #287)

- **What:** `main` at `3f02898a`. Its tree is identical to the gated #287 branch
  (MAKE_EXIT=0), so it was rebuilt to stamp the commit, not re-gated.
  Stop at 18:54:57Z, all old processes gone 1 s later, start 18:54:58Z, RPC up
  at 18:56:32Z. `NRestarts=0`.
- **Verified live:**
  - `bmc_build_commit 3f02898a`, not dirty, at the tip (967,731).
  - 5 indexes synced; 5 ZMQ topics.
  - No FATAL and no false config warnings.
  - Production's debug.log has 0 NUL bytes.
- **Effect on the Core v31.1 rerun, which was running on a different NVMe:**
  - Its blocks per minute were 443 at 18:56, against 507 to 1,465 (mean 889) in
    the 15 minutes before. From 18:57 it was at its usual pace while
    production's mempool reload ran (to 19:01:18).
  - At most ~30 to 40 s of Core time, within Core's own minute-to-minute noise
    (it did 507 at 18:34 with no restart).
  - Recorded in docs/reports/2026-09-18-run27/README.md.

## Backfill, 2026-09-25 to 2026-10-07: how these entries were reconstructed

The entries below were written on 2026-10-07, after the fact, from the records
that survive. Nothing in them is new measurement.

- **Commit:** the `bmc_build_commit` string compiled into each
  `asm/daemon/bmcbitcoind.deploy-*` snapshot, and its dirty flag read from the
  compiled `rj_bool` argument. Every snapshot below is clean except
  `deploy-20260927f`.
- **PRs carried:** the first-parent merges between one snapshot's commit and the
  next.
- **Restart times:** each process's first `[config] loaded` line in
  `logs/main/bitcoin.main.log*` and the `[serve] shutting down (signal 15)` line
  before it. The systemd journal on this box starts at 2026-09-30 21:03Z, and it
  agrees with the log from there on.
- **Why and verification:** worklog/ (2026-09-27 to 2026-10-05), the
  resume notes, docs/releases/, docs/reports/2026-10-06-core-vs-bmc-performance-release.md,
  INCIDENT_2026-10-07_reader_lane_fd_leak.md, and the session notes. Where none
  of them says why a deploy was made or how it was checked, the entry says
  "not recorded".
- **Restarts with no snapshot on disk:** 2026-09-24 21:51:39Z, 2026-09-25
  00:05:20Z, 2026-09-25 14:10:22Z (#303, below), 2026-09-25 15:20:08Z (the
  rollback, below) and 2026-09-25 20:29:50Z. Which binary the first two and the
  last one ran is not recorded.
- **Two snapshots were never started:** `deploy-20260927b` and
  `deploy-20261003a`.

## 2026-09-25 08:25Z — `deploy-20260925b`: the batches since 09-19 (PRs #288–#302)

- **Why:** not recorded in a worklog. A session note from that day says the
  day's two deploys before 14:10Z each had a next-block watch because the
  operator asked for one. Their results are not recorded.
- **What:** `main` at `4a5c95e2` (merge of #302), clean build. Since
  `deploy-20260919c` it carries:
  - #289, the catch-up-done heartbeat;
  - #295, the Mac's shared fixes;
  - #296, the txvb worker pool on mutex+condvar;
  - #298, no dial without a free candidate;
  - #299, the per-thread mapping cache made fully associative (LRU);
  - #300 and #301: the 481,827 fixture, and dial helpers that close inherited fds;
  - #302, getpeerinfo's `synced_headers`/`synced_blocks` from the peer's
    best-known block;
  - direct commits: `bmc.bootcatchup` defaults to 0, the license, and the
    run 29 report;
  - docs PRs #288, #290 and #292.

  The gate is not recorded. Process start 08:25:49Z.
- **Verified live:** not recorded.

## 2026-09-25 15:38Z — `deploy-20260925d`: the boot fill's double close (PRs #303, #306)

- **Why:** #303 (a new leg is asked for headers from pprev, as Core does) was
  deployed at 14:10:22Z from a build that has no snapshot on disk. It was
  checked for what it changed, peers' synced heights, and passed. But the apply
  had stalled at 968,555: six blocks were stored and none applied (heartbeat
  `tip=968555 stored=968561`), and RPC served a stale tip for 70 minutes.
  - #303 made the boot fill read the store, which exposed a double `close()` on
    a failed candidate. The second close took the store's cached blk-file fd,
    and the next file opened reused that number. bmc_osx `132c6f7e` named it.
  - Production was rolled back to the pre-#303 build at 15:20:08Z and caught up
    with Core in about 80 s.
- **What:** `main` at `593aff66` (merge of #306: each failed candidate's fd is
  set to -1 after its close; `test_leg_close_labels` checks the rule). Carries
  #303 as well. Clean build. Process start 15:38:41Z. The gate is not recorded.
- **Verified live:** not recorded beyond "production has run it since 15:38"
  (worklog/2026-09-25-note-for-osx-2.md, in git history at `0b9e27a3`).
- **Found:** a deploy is not verified until a new block has been applied: tip
  and hash equal to the oracle's, and heartbeat `tip == stored`. Watch for this
  even when the deploy is about something else. This became the standing deploy
  rule.
- The process was stopped at 20:24:04Z and a process started at 20:29:50Z with
  no new snapshot. That restart is not recorded.

## 2026-09-26 00:04Z — `deploy-20260926a`: compact-block short-id count (PRs #305, #307–#310)

- **Why:** cmpctblock_build wrote the short-id count as a single byte. Every
  compact block served for a block of 254 or more transactions was malformed
  (from bmc_osx 360b06e6).
- **What:** `main` at `0704f377` (merge of #310), clean. It also carries:
  - #305, the dial-helper ack byte;
  - #307, the 481,827 test's Mac path;
  - #308, the live-walk MuHash printed byte-reversed, as Core prints it
    (`695a719c`; #321 later found this a double reversal);
  - #309, an SCR-1d test.

  Process start 00:04:41Z. The gate is not recorded.
- **Verified live:** not recorded.

## 2026-09-26 01:58Z — `deploy-20260926b`: ban-table slot claim (PRs #311–#314)

- **What:** `main` at `32857aae` (merge of #314), clean. Fixes from the Mac's
  note-for-x86-2:
  - #314: every ban-table writer claims its slot under `mis_lock`;
  - #312: a ban expires by CAS;
  - #313: `mpool_get` builds its pointer from the `blob_off` it checked;
  - #311: the mempool journal checks TAIL before copying a body.

  Process start 01:58:24Z. The gate is not recorded.
- **Why / Verified live:** not recorded beyond the PR subjects.

## 2026-09-26 05:12Z — `deploy-20260926c`: banlist.json persists (PR #315)

- **What:** `main` at `92d536cc`, clean. Saves to banlist.json are serialised by
  an flock, and `setban` now persists. Process start 05:12:49Z.
- **Why / Verified live:** not recorded beyond the PR subject.

## 2026-09-26 09:57Z — `deploy-20260926d`: no strike during a local outage (PR #316)

- **Why:** a host-wide network silence had closed every long-lived peer as
  `sync-failed-3x`.
- **What:** `main` at `1d36e282`, clean. A sync pass's failure is not a strike
  when no leg received anything during it. Process start 09:57:51Z.
- **Verified live:** not recorded for the deploy.
- **Found later (09-27):** zero singleton strikes in 34 hours. A second
  three-minute silence (09-27 12:44Z) still cost five legs their third strike in
  its tail, and that is still open as a design question.

## 2026-09-26 12:43Z — `deploy-20260926e`: reorg probe held during an outage (PR #317)

- **What:** `main` at `7dacd8ab`, clean. No reorg probe starts while no leg has
  heard anything for 20 s. Snapshot written 12:35Z, process start 12:43:17Z.
- **Why / Verified live:** not recorded beyond the PR subject.

## 2026-09-26 14:55Z — `deploy-20260926f`: the announced-block claim (PR #318)

- **What:** `main` at `a3e598f9`, clean. The in-flight claim on an announced
  block is taken when the pass starts. Before this, a skipped pick held the
  claim for up to 600 s and every other leg was refused the block. Process start
  14:55:14Z.
- **Why / Verified live:** not recorded beyond the PR subject. The same commit
  ran the assumevalid=0 full-verification sync that finished 09-27.

## 2026-09-27 09:10Z — `deploy-20260927a`: safegcd scalar inverse (PR #319)

- **What:** `main` at `0a28906a`, clean. `sc_inv_var` by safegcd: 3.55 →
  0.67 µs, and ECDSA verify 21.9 → 20.7 µs. Revert-checked three ways.
  Process start 09:10:20Z.
- **Verified live:** 968,821 stored 2.7 s after Core (worklog/2026-09-27.md).

## 2026-09-27 09:43Z — `deploy-20260927b`: `fe_pow_sqrt` + `fe_inv_var` (PR #320), never made live

- **What:** `main` at `0151dd8c`, clean. BIP340 verify 25.9 → 22.4 µs. Gate
  MAKE_EXIT=0.
- **Never started.** The snapshot was written at 09:43:40Z, but production
  logged no restart between 09:10 and 12:07. #320 first ran in production in
  `deploy-20260927c`.

## 2026-09-27 12:07Z — `deploy-20260927c`: the MuHash byte order (PR #321)

- **Why:** the no-height `gettxoutsetinfo` MuHash was printed byte-reversed: a
  double reversal since 09-25 (`csi_rpc_run` plus #308's `hex_rev`).
- **What:** `main` at `781bc354`, clean. Carries #320 too. Process start
  12:07:04Z.
- **Verified live:** the live answer, the coinstats row and Core agree at
  968,837 (`b0982e65…`). 968,843 was stored 0.0 s after Core.

## 2026-09-27 13:05Z — `deploy-20260927d`: the Mac's shared fixes (PR #322)

- **What:** `main` at `33843749`, clean. The `addr_hist` race (TSan: 22 reports
  before, 0 after; the facade calls it from a thread per connection), the
  passphrase flush, and related fixes. Process start 13:05:14Z.
- **Verified live:** `/address` returned 200, and 4 concurrent `/address/txs`
  calls returned 200. The worklog gives the same next-block line as for
  deploy e ("968,889 stored 2.8 s after Core"). 968,889 is after this
  process's lifetime (the tip was 968,842 at 13:05 and 968,888 at 20:43),
  so this deploy's next-block figure is not recorded.

## 2026-09-27 20:43Z — `deploy-20260927e`: the map-cache magic (PR #323)

- **What:** `main` at `caa0f2da`, clean. `MAP_MAGIC` lived at st+120, which is
  fd-cache slot 7, and now lives at the dword at st+52. This was latent in
  production, where the block-filter builder maps the archive itself. Process
  start 20:43:37Z.
- **Verified live:** 968,889 stored 2.8 s after Core.

## 2026-09-27 22:49Z — `deploy-20260927f`: mutated compact block (PRs #324, #325) — a dirty build

- **What:** `main` at `ca255a15` (merge of #325):
  - #325, the Mac's item 16: a mutated compact block is dropped and
    re-fetched, never marked invalid;
  - #324, store-CLI and `multisig_verify` fixes, which link into no runtime
    binary.

  Process start 22:49:49Z.
- **The binary's dirty flag is set.** It is the only snapshot in this backfill
  built from a tree with uncommitted changes. What the change was is not
  recorded. The docs PR #326 was being prepared in the same checkout that
  evening, which could explain it, but that is not established.
- **Verified live:** not recorded. The worklog says production ends the day on
  this snapshot. Production had not hit the #325 case: no `invalid.dat`, and
  968,824 applied normally.

## 2026-09-28 00:52Z — `deploy-20260928a`: MuHash safegcd inverse (PR #329)

- **What:** `main` at `240c1ece`, clean. It carries:
  - #329: `num3072_inv.c`, a port of Core's `Num3072::GetInverse`.
    `MuHashFinalize` went from 1,861 to 27.9 µs (Core 28.0).
  - #327: the module bench suite.
  - Docs PRs #326 and #328.

  Gated as its own PR. Process start 00:52:10Z.
- **Verified live:** confirmed on the next block, 968,911, against Core (tip,
  hash, ≤ 1 s lag). The MuHash digest was checked live against Core at the
  same height.

## 2026-09-28 01:39Z — `deploy-20260928b`: ElligatorSwift constant-time and unbiased (PR #330)

- **What:** `main` at `11bbe4b8`, clean.
  - A constant-time comb for k·G and a w=4 window for k·P.
  - A Jacobi square test.
  - The encoder now draws the branch from the hash. The fixed order had biased
    the 64 wire bytes.

  ElligatorSwift create went from 108 to 21 µs, and ECDH from 65 to 40 µs.
  Process start 01:39:19Z.
- **Verified live:** real BIP324 v2 handshakes observed completing. The
  next-block figure is not recorded separately.

## 2026-09-28 02:08Z — `deploy-20260928c`: ChaCha20 in AVX2 (PR #331)

- **What:** `main` at `25b1a33f`, clean. `chacha20_avx2.asm`, which the MuHash
  keystream dispatches to: 1 MB went from 1.15 to 0.30 ns/B. Process start
  02:08:56Z.
- **Verified live:** confirmed on 968,921. The live MuHash digest equalled
  Core's at 968,920, and v2 handshakes completed.

## 2026-09-28 02:28Z — `deploy-20260928d`: SHA-1 SHA-NI, SHA-512 unrolled, Base58 limbs (PR #332)

- **What:** `main` at `21ac9750`, clean. Process start 02:28:37Z.
- **Verified live:** confirmed on 968,922.

## 2026-09-28 04:07Z — `deploy-20260928e`: GLV, the comb everywhere, SHA-256 and GCS (PRs #333, #334)

- **What:** `main` at `31c65846` (merge of #334), clean. It carries:
  - GLV for ECDH: 39.7 to 30.9 µs;
  - the comb at every k·G caller;
  - SHA-256 at Core's speed;
  - the block-filter builder: 21.6 to 3.7 ms;
  - script rows in a sighash session;
  - #333, docs.

  Process start 04:07:36Z.
- **Verified live:** confirmed on 968,934.

## 2026-09-28 11:34Z — `deploy-20260928f`: three Mac testnet4 fixes (PRs #335, #336)

- **What:** `main` at `982fd78b`, clean. #336 cherry-picked three fixes from
  bmc_osx with `-x`:
  - the archive frame check accepts the chain's magic;
  - a hole below the archive tip is re-fetched whatever `bmc.bootcatchup`
    says;
  - the reorg apply moves past the gap.

  Each was revert-checked by mutation. `-Werror`, gate MAKE_EXIT=0. Process
  start 11:34:23Z. #335 is docs.
- **Verified live:** confirmed on 968,987.

## 2026-09-28 18:35Z — `deploy-20260928g`: memtable shape sizing, the cluster claim memo (PRs #337, #338)

- **What:** `main` at `99285ae3`, clean. The Mac's PR #337, landed the x86
  way:
  - issue #294: a third sizing rule on the store's shape, so a restart in the
    middle of a sync no longer sizes the memtable for the steady state;
  - issue #304: two rules about which peers are believed, so a cluster of
    Knots peers on a rejected fork no longer starts the parallel downloader.

  Revert-checked by mutation, gate MAKE_EXIT=0 with 402 markers. Process start
  18:35:30Z. #338 is docs.
- **Verified live:** confirmed on 969,033 at 18:39:35Z. The first boot logged
  the new shape line.

## 2026-09-28 22:44Z — `deploy-20260928h`: the reorg probe's rejection memo (PRs #339–#341)

- **What:** `main` at `5dae51ae` (the Mac's PR #340, merged from their branch).
  A leg whose probe rejected a candidate chain is not probed again for an hour
  (`PROBE_REJECT_MEMO_S` 3600). Before this, the #304 fork was re-probed every
  30 s.
  - Revert-checked: with `probe_memo_active` forced to 0, 2 checks fail.
  - Gate MAKE_EXIT=0 with 402 markers.
  - The merged tree diffs empty against the gated cherry-pick.

  Process start 22:44:32Z. #339 and #341 are docs.
- **Verified live:** confirmed on 969,060.

## 2026-09-29 02:22Z — `deploy-20260929a`: Core's download shape (PRs #342–#344)

- **Why:** asked to match Core's default network settings for a fair A/B. bmc
  had used 8 download peers to Core's 10 (8 full-relay + 2 block-relay-only), a
  4,096-block window to Core's 1,024, and idle legs held beside the workers.
- **What:** `main` at `0dde606d`, clean.
  - `bmc.catchupworkers` is derived as `bmc.maxoutbound + bmc.blockrelayonly`
    (10).
  - The window is 1,024.
  - Idle legs are closed by name before the parallel download and re-dialled
    after it.

  Process start 02:22:01Z. #342 and #343 are docs.
- **Verified live:** confirmed on 969,089.

## 2026-09-29 13:42Z — `deploy-20260929b`: the even comparison (PRs #345–#347)

- **What:** `main` at `b27e3c18`, clean. bmc's defaults now equal Core's:
  - dbcache 450 MiB;
  - no transaction announcements taken during IBD;
  - the script-thread count stated at boot.

  The harness runs Core's bench protocol by default. Process start 13:42:30Z.
  #345 and #346 are docs.
- **Verified live:** RPC up with the tip equal to the oracle's at 969,161.
  Confirmed on 969,162 at 14:06:25Z: hash equal, lag 0 s, tip = stored.
- **Found later (09-30 14:05 restart):** with no announcements taken in IBD, a
  restart took no transactions until the next block connected, 7 m 48 s that
  time. #357 fixed it in `deploy-20260930e`.

## 2026-09-30 00:16Z — `deploy-20260930a`: the exec-lock wait/hold log (PR #348)

- **Why:** four times in three days, the whole RPC surface (JSON-RPC and the
  facade) answered nothing for over 90 s within two seconds of a new block, and
  the log could not say who held `g_exec_lock`.
- **What:** `main` at `8d7988e9`, clean. Every take and release of the lock is
  timed. A wait or hold of 2 s or more (`BMC_RPC_EXEC_LOG_MS`) logs one
  `[rpc] exec lock:` line that names the method or route.
  - `make -k test` MAKE_EXIT=0.
  - `gate-log-check` flagged only `test_rpc_signer`'s intentional segfault, and
    the deploy went ahead on that reading, on the operator's word.

  Restart at 00:16:15Z. RPC was up at 00:16:54Z.
- **Verified live:** `bmcgetcapabilities` build `8d7988e9`, not dirty. 5 indexes
  synced, tip 969,229 = Core's, and peers went from 0 to 3 in the first minutes.
  Stop saved 80,150 mempool transactions.
- **Found:** the first named holders, at 07:21Z: `getrawmempool (excl) held
  3467 ms` and `getmempoolinfo (shared) held 2885 ms`, at a 77,800-tx pool. These
  led to #355.

## 2026-09-30 01:13Z — `deploy-20260930b`: RPC waits on the worker without the lock (PRs #349–#351)

- **What:** `main` at `49e26354`, clean. #349 means a handler that waits on the
  worker no longer holds the execution lock, which was the shape of the 90 s
  stalls. #350 is the signer fixture's stderr, test only. #351 is docs, with
  one direct worklog commit. Process start 01:13:04Z.
- **Verified live:** confirmed on 969,234.

## 2026-09-30 09:42Z — `deploy-20260930c`: block lookups off the lock (PRs #352–#354)

- **What:** `main` at `75563b6f`, clean. #353 moves `getblockhash` and
  `getblockheader` into the fast lane: the pollers' per-block lookups answer
  during any slow holder. #352 and #354 are docs. Process start 09:42:00Z.
  The gate waited for run 31 to finish.
- **Verified live:** confirmed on 969,289, hash equal and tip = stored. That
  block landed during the 30 s RPC start-up, so the watch shows a start-up lag,
  not an apply lag.

## 2026-09-30 14:05Z — `deploy-20260930d`: the mempool readers cached and in their own lane (PR #355)

- **What:** `main` at `9b0bb505`, clean.
  - A per-slot parse cache (`mpc_weight`) for `getmempoolinfo` and
    `getrawmempool`.
  - The seven mempool readers run in a NOLOCK lane of their own.

  Revert-checked both ways. Process start 14:05:05Z.
- **Verified live:** confirmed on 969,307 at 14:12:31Z, in the same second as
  Core, hash equal, tip = stored.
- **Found:** this restart took no transaction announcements for 7 m 48 s,
  until 969,307 connected. That was #347's IBD gate, fixed by #357.

## 2026-09-30 22:52Z — `deploy-20260930e`: the relay gate at the heartbeat; the pool lock timed (PRs #356–#359)

- **What:** `main` at `d1d332fa`, clean.
  - #357: the relay's IBD gate is refreshed at the heartbeat (from bmc_osx
    `f8611830`).
  - #359: the pool lock is timed and named, and `getrawtransaction`'s mempool
    consult moved off the execution lock (from bmc_osx `71f4369d`).

  Each was gated on its own head. #359 was gated again rebased on #357:
  MAKE_EXIT=0, `GATE LOG AUDIT OK`, 442 tests. #359's revert check: without the
  yield, `getchaintips` waited 1,700 ms. #356 and #358 are docs. Restart
  22:52:33Z, RPC up 22:53:23Z.
- **Verified live:** confirmed on 969,359, applied 22:58:46Z with the oracle's
  hash. "tx announcements are taken again" was logged at the first heartbeat
  (22:54:42). The mempool.dat reload took 72,674 of 72,951 transactions in
  9 m 12 s.
- **Found:** the first pool-lock lines were a convoy, not one long holder. At
  23:01:35, waits of about 1.2 s followed releases of 0–3 ms.

## 2026-10-01 16:06Z — `deploy-20261001a`: the download chunk as a setting (PRs #360, #361)

- **What:** `main` at `a19a624f`, clean. #361 adds `bmc.dlcchunk` (default 16),
  and cursor help can fire again inside Core's 1,024 window. In an A/B to
  300k, 16 beat 40 by 19.5% and 14.1%. #360 is docs. Process start 16:06:04Z.
- **Verified live:** confirmed on 969,463, hash equal to the oracle's.
- The restart overlapped the first minutes of run 32's first attempt, and that
  attempt was later cut.

## 2026-10-01 18:51Z — `deploy-20261001b`: mempool policy to Core v31.1 (PRs #362, #363)

- **Why:** BlockYard's differential found 15 + 14 of 35 missing children, and
  2 of 246 clusters differing from Core.
- **What:** `main` at `f332e791`, clean. #363:
  - cluster limits only (ancestor and descendant counts deprecated);
  - `limitclustercount` capped at 64 and actually wired;
  - v31.1 RBF: rule 5, PaysForRBF and the feerate-diagram check;
  - optimal linearization.

  #362 adds `MAIN_C_HDRS` and `make header-check`. Process start 18:51:28Z.
- **Verified live:** confirmed on 969,480, hash equal. `getmempoolinfo` reports
  `limitclustercount 64`, `limitclustersize 101000`, `optimal true`.

## 2026-10-02 03:58Z — `deploy-20261002a`: eviction by cluster, the facade batch, the Core-parity batch (PRs #364–#369) — crash-looped, production down 23 h

- **What:** `main` at `1606aa36`, clean. It carries:
  - #366, eviction scores whole clusters;
  - #368, the facade's `POST /internal/mempool/txs` reads under one pool-lock
    hold per slice;
  - #369, the 17-commit Core-parity batch: no `wtxidrelay` sent, Core's fee
    rounding, `submitpackage` with package RBF, `stopatheight`, the IBD latch,
    and more;
  - #364, the one-oracle move (scripts and config).

  Each was gated 442/442 with the audit OK. Restart 03:58:54Z.
- **Reported verified, and it was not.** It applied 969,530 with the oracle's
  hash and logged the new IBD latch. It then segfaulted at 04:02:02Z, and
  crash-looped about 40 s after every restart, once mempool.space re-synced
  through the facade. systemd gave up after 12 restarts at 04:28:05Z.
  Production was down until 2026-10-03 13:16:40Z. Nobody looked until the next
  session ran `systemctl status`.
- **Cause:** #368's batch route called `rpc_chain_tx_blockhash` from the facade
  thread without the execution lock, and `irs_refresh` zeroes each kept run's
  map in place. All 11 crashes faulted at `0x6a61e3bd8`, which is NULL plus the
  run's sparse-index offset plus the first binary-search probe. That named the
  bug without a core dump. Fixed by #373.
- **Found:** one good block proves only the apply path. A deploy is verified
  only after 10+ minutes with `NRestarts=0`, once the RPC clients have
  reconnected. Check `systemctl is-active` at the start of every session.

## 2026-10-03 03:30Z — `deploy-20261003a`: ECDH by the Jacobian port (PR #371, #372), never made live

- **What:** `main` at `4483e11d`, clean. #372: ECDH k·P by the Jacobian
  `ecmult_const` port, 1.06× Core. #371 is docs.
- **Never started.** The snapshot was written while production sat in the
  failed state. The next process start, 10-03 13:16:40Z, ran a later build.

## 2026-10-03 13:16Z — `deploy-20261003b`: the crash fix (PR #373)

- **What:** the head of the #373 branch, `af04f538`, clean. Its tree is
  identical to the merge `1af4432b`, which the resume note names for this
  snapshot.
  - The facade batch route's txid-index lookup takes the execution lock.
  - `gettxspendingprevout` left the lock-free mempool lane, which had had the
    same race since 09-30.

  Snapshot written 04:12Z. Production was started on it at 13:16:40Z, ending the
  23 h outage.
- **Verified live:** not recorded beyond its listing as the rollback from 03c.
- **Found:** `getmininginfo` held the exclusive exec lock from 13:17:27 to
  13:19:57, a ~150 s RPC freeze after a restart into catch-up.
  `chainwork.dat` was ruled out. #376 added per-step timings, and the cause is
  still unexplained.

## 2026-10-03 15:07Z — `deploy-20261003c`: wtxid relay; the serve child follows the archive; buffered v2 messages (PR #374)

- **What:** `main` at `ace3a684`, clean, gated on its head (443 tests, audit OK).
  - `wtxidrelay` is sent again, with `MSG_WTX` announcements, and both getdata
    servers serve `MSG_WTX`.
  - The serve process follows `index.dat`. Its tip had been frozen at the boot
    height: the old process reported `tip=969479` at shutdown, 49 blocks stale.
  - A decrypted v2 message no longer waits for the peer's next packet.

  Restart 15:07:36Z.
- **Verified live:** RPC up at 15:07:52, tip equal to the oracle's at 969,739,
  and 0 restarts 12 minutes in. Every outbound leg negotiated `addrv2=1
  wtxid=1`.

## 2026-10-03 15:37Z — `deploy-20261003d`: Core's reject details (PR #375)

- **What:** `main` at `4302ed6f`, clean. `sendrawtransaction`,
  `testmempoolaccept` and `submitpackage` now give Core's `reason, debug` text
  and decode-failure messages, and TRUC's checks run in Core's order.
  `validation/reject_details_core_diff.sh` gave 16/16 byte for byte. Process
  start 15:37:46Z.
- **Verified live:** on 969,741. A clean restart: the longest exec-lock wait was
  3 s, and the 150 s freeze did not reproduce.

## 2026-10-03 16:22Z — `deploy-20261003e`: the crash handler; the chainwork tail (PR #376)

- **What:** `main` at `d09d2bd3`, clean.
  - `crash_trace.c`: a fatal signal writes the crashing stack, as text-segment
    addresses only, and the process still dies of the signal. `LimitCORE=0`
    stays, because the wallet seed is in memory.
  - Chainwork lookups past the end of `chainwork.dat` read only the missing
    headers.
  - `getmininginfo` logs per-step timings for a call over 1 s.

  Restart 16:22:58Z.
- **Verified live:** not recorded.

## 2026-10-03 16:45Z — `deploy-20261003f`: Core's script-failure reasons (PR #377)

- **What:** `main` at `5ca25aee`, clean. Script failures are reported as
  `mempool-script-verify-flag-failed (<ScriptErrorString>)`, with Core's input
  and prevout detail. The differential gave 22/22. Process start 16:45:58Z.
- **Verified live:** not recorded separately.

## 2026-10-03 20:40Z — `deploy-20261003g`: RPC admission in Core's stage order (PR #378)

- **What:** `main` at `230074a4`, clean. The RPC paths check inputs, then
  fees/RBF/TRUC, then scripts, so a transaction failing two stages is named by
  the stage Core names. Reject-details differential 26/26. Process start
  20:40:37Z.
- **Verified live:** on 969,760.

## 2026-10-03 23:45Z — `deploy-20261003h`: six audit fixes (PR #379)

- **What:** `main` at `f1b7d66c`, clean. Its tree equals the gated `4d0e904a`:
  a clean gate, 444/444, with the audit, link and header checks OK. The six
  fixes:
  - an `axt_read_events` mutex;
  - outbound v2 buffering;
  - helper-dialed services and the self vote;
  - the serve side's `reorg_gen`;
  - the inbound version tip;
  - the gbt reason on the stack.

  4 tests revert-checked. Restart 23:45:17Z. Run 33 was restarted fresh within
  seconds of it.
- **Verified live:** a next-block watch was started. Its result is not recorded.
- **Found later:** this build logged 21 `[rpc] exec lock:` lines in two days,
  each a 2.1–2.7 s wait behind holders of 0–16 ms. That fed the 10-05 RPC lanes
  plan.

## 2026-10-05 17:46Z — `deploy-20261005a`: the RPC lanes (PRs #380–#383)

- **What:** `6ed54746`, "integrate: RPC lanes (A0, A1, A2, A3, A5)", clean:
  the head of the #383 branch. Its tree equals #383's merge `0319e1eb` except
  for 18 lines of `docs/PERFORMANCE.md`. It carries:
  - lanes for the txid index and for `getblock` (the reader lane, `3b807cc6`);
  - a class-aware facade lock;
  - O(1) `getmempoolinfo`;
  - the undo capture taking Phase 1's prevout (B1+B2);
  - the header phase asking four peers;
  - #380 `bmc.dlshape=core` and the benchlog lines;
  - #381 coinstats from genesis;
  - #382 housekeeping.

  Snapshot written 17:28Z, restart 17:46:19Z. The gate is not recorded.
- **Verified live:** not recorded as a next-block check. Run 37's row (10-06)
  says 0 exec-lock waits ≥ 2 s since this deploy, and `getmempoolinfo` takes
  5 ms.
- **Found later (10-07):** the getblock reader lane kept a store handle (3 fds)
  and an 8 MB buffer in `__thread` storage, never released. The Esplora facade
  runs a thread per connection, so it leaked on every facade block read.
  Every snapshot from this one through `deploy-20261006d` carries the leak;
  see `deploy-20261007a` and INCIDENT_2026-10-07_reader_lane_fd_leak.md.

## 2026-10-06 05:41Z — `deploy-20261006a`: getrawtransaction by byte range; BIP9 cached (PRs #384–#387)

- **Why:** run 37's RPC rows (A7, A8). `getrawtransaction` took 14 ms single
  and 382 ms at 32 clients, against Core's 4 / 5. `getdeploymentinfo` held the
  exclusive lock for 2.0–2.1 s.
- **What:** `main` at `c2229ded`, clean. It carries:
  - #387: `getrawtransaction` reads the record's byte range, and the BIP9 walk
    is cached per period boundary;
  - #384 and #385: eviction accounting;
  - #386: docs.

  Restart 05:41:43Z.
- **Verified live:** on the next block, with zero restarts.
  `getdeploymentinfo` took 1.6 s once after the restart, then 4 ms.

## 2026-10-06 06:08Z — `deploy-20261006b`: the txindex tail hash-indexed (PR #388)

- **What:** `main` at `01f9c7fa`, clean. A recent transaction now costs what a
  run record costs. Before this, every lookup scanned the unsorted tail
  linearly, and the tail is 564 MB on production. The serve process now holds
  the tail's hash table, 128–256 MB over the fold cycle. Restart 06:08:55Z.
- **Verified live:** on the next block, with zero restarts. Measured on
  production after it: `getrawtransaction` 3 ms single and 5 ms at 32 clients
  (Core 3 / 5).

## 2026-10-06 11:59Z — `deploy-20261006c`: the JSON arena; the index worker (PRs #389–#392)

- **What:** `main` at `01d235f6`, clean. It carries:
  - #392: one JSON arena per request, a span-copying escaper, and hex encoded
    in place. getblock v2 single went from 73 to 58 ms, and the 32-client
    median reached parity. The peer probes also end on their own clocks
    (B9 part 1).
  - #390: index writes moved off the applier into a forked index worker.
  - #389 and #391: docs.

  Restart 11:59:34Z.
- **Verified live:** thirteen saved responses byte-identical to the previous
  build's.
- **Not a rollback target.** Like every build before `deploy-20261006d`, it
  replays the UTXO WAL from byte 0. It would drop tombstones from a datadir
  that 06d or later has written, because B3 punches a hole over the retired
  WAL bytes and `utxo.idx` holds the first live byte. It also carries the
  reader-lane fd leak.

## 2026-10-06 20:03Z — `deploy-20261006d`: B3 async flush, B8 chainwork in step, M1 memory naming (PRs #393–#396)

- **What:** `main` at `b194dd01`, clean. It carries:
  - #394 M1: named memory regions, and the `[mem]` lines;
  - #395 B8: the chainwork records kept in step during the parallel download;
  - #396 B3: the memtable flush freezes a private copy, and a forked writer
    builds the run. The WAL is hole-punched below the checkpoint.
  - #393: docs.

  The gate passed in a worktree at 19:24Z: main+M1+B8+B3 plus the
  `test_utxo_catchup_timing` fix `e53301a3`, MAKE_EXIT=0. Deployed at 20:03:56Z
  on the operator's "run the deploy commands".
- **Verified live:**
  - 970,223 applied 20:05:55Z with the oracle's hash.
  - Tip 970,225 = oracle at 20:16, and the facade answered.
  - `NRestarts=0` 11 minutes in.
  - mempool-backend had been failed since 10:04Z (V8 heap OOM). It came back
    on a 16 GB heap at 21:33:41Z and was in sync by 21:34:43Z. The client-load
    check closed at 21:49Z: production pid 3144426, `NRestarts=0`.
- **Found:**
  - **The getblock reader-lane fd leak,** latent since `deploy-20261005a` (the
    lanes integration `6ed54746`, reader lane `3b807cc6`). This process ran out
    of descriptors on 10-07 at 16:26:22Z (1,023/1,024), and RPC and the facade
    were dead for 2 h 17 m. See `deploy-20261007a`.
  - **The B3 tip zombie.** The writer is reaped only by `fz_poll`, which runs
    once per applied block, right after the fork. The flush writer forked at
    block 970,267 (pid 1959235, 2026-10-07 01:16:41Z) sat as a zombie for
    22.5 min, until block 970,268. The adopt, the WAL hole-punch and the frozen
    copy's release lagged one block interval. This is safe: a crash replays the
    WAL, the hook waits before the next freeze, and shutdown reaps. Fixed in
    #400 (the idle-rest poll), with the test in #403.
- **Rollback:** do not roll back past 06d. Every snapshot before it replays the
  UTXO WAL from byte 0 and would drop tombstones from a datadir that 06d or
  later has written.

## 2026-10-07 18:42Z — `deploy-20261007a`: the reader lane released at thread exit (PR #402, with #400)

- **Why:** production RPC was dead from 16:26:22Z. `accept()` got EMFILE at
  1,023/1,024 fds: the Esplora facade's thread per connection leaked 3 fds per
  getblock lane. mempool.space stalled at 970,365. P2P sync went on, so
  `is-active` and the tip looked healthy. The operator noticed at 18:22Z.
- **What:** `main` at `54ffb790`, clean.
  - #402: the reader lane closes its store handle and frees its 8 MB buffer at
    thread exit, via a pthread-key destructor (`asm/rpc_chain.c`).
    `test_rpc_chain` was watched to fail on the unfixed code (14 → 206
    descriptors over 64 threads).
  - #400: B9 part 2, the idle tick; B11, the anonymous memtable; B10, the
    claim clamp; and B3's reap at the tip.
  - Docs PRs #397–#399.

  Built in a clean worktree at the merge commit, full gate MAKE_EXIT=0. The
  operator chose "fix first, then deploy" over a restart on the leaking build.
  Started 18:42:56Z (systemd `ActiveEnterTimestamp`).
- **Verified live:**
  - RPC answering at 18:43:46Z.
  - New blocks 970,378 and 970,379 hash-identical to the Core v31.1 oracle's.
  - `NRestarts=0` at 10+ minutes.
  - fd count flat at 66–67 across facade traffic, against 1,023 before.
  - mempool backend synced to the tip.
  - At 20:42Z, still healthy at 970,389 with 66 fds.
- **Rollback:** `deploy-20261006d` is the only rollback target. It leaks fds, so
  use it only as a bridge and watch the descriptor count. Do not roll back past
  06d: every snapshot from `deploy-20261005a` through `deploy-20261006d`
  carries the fd leak, and every snapshot before 06d replays the UTXO WAL from
  byte 0 and would drop tombstones from a datadir that 06d or later has
  written. Never `deploy-20261006c`.
- #403 (the B3 reap-at-tip test) and #404 (B12, the header leader switch)
  landed after this deploy without a redeploy. #403 is test-only, and B12 only
  matters for fresh syncs.

## 2026-10-09 20:53Z — `deploy-20261009a`: the heap, the merge budget, the header ranges, `-maxtxfee` (PRs #403–#415)

These two entries (09a and 10a) were written on 2026-10-24 from the
production log, the session notes of the day and the build worktrees, which
were still on disk. Nothing in them is new measurement.

- **Why:** the operator asked for main to go live once #413–#415 were merged.
  Run 45, the from-genesis benchmark sync that had just ended, had passed
  with MuHash identical to Core's at 970,572.
- **What:** `main` at `92c9f24a`, clean.
  - #407 (M2): no fork copies of the memtable; `dbcache` is the whole UTXO
    heap.
  - #408 (M3): a deferred merge obeys the run budget at any run count.
  - #405 (B13): a staller is banned on its second stall, not its first.
  - #409 (B14): the dead-weight rule judges only the time a worker was free
    to fetch.
  - #404, #410, #412, #413 (B12): the header leader switch, then the header
    chain in parallel ranges from anchor hashes, ended when every range is
    settled, with their children reaped.
  - #414: the wallet reads `-maxtxfee` from the config; it had been capped at
    a constant 0.1 BTC.
  - #403 (test only, the B3 reap at the tip) and docs PRs #401, #406, #411,
    #415.

  The snapshot is byte-identical to the binary in the build worktree
  `.claude/worktrees/deploy-20261009a`, which is clean at `92c9f24a`. Only
  the daemon was swapped; the helpers stayed as they were.
- **Started:** 20:53:19Z, at tip 970,676. `deploy-20261007a` stopped at
  20:53:16Z after 2 days 2 hours with no restart.
- **Verified live:**
  - RPC answering, and the tip and its hash identical to the Core v31.1
    oracle's, a minute after the start.
  - New block 970,677 applied at 21:21Z, hash-identical to the oracle's; the
    heartbeat read `tip=970677`.
  - `active`, same pid and `NRestarts=0` at 28 minutes; 57 fds.
  - The heartbeat's `sync_failing=1` was the old build's reading as well. It
    counts outbound peers with a recently failed block request (1 of 8), and
    it did not hold the tip back.
- **Restarts on the same snapshot:** none. It ran until the next deploy.
- **Rollback:** `deploy-20261007a`, with the notes under it. That was true
  until `deploy-20261010a` wrote its first run; it no longer holds (see
  10a's rollback note).

## 2026-10-10 04:28Z — `deploy-20261010a`: the frozen copy's pages, Bloom filters sized to the run (PRs #416, #417)

- **Why:** run 46, a from-genesis sync of these two changes, passed with
  MuHash identical to Core's at 970,710. It was ready in 3:17:55, 47 minutes
  ahead of run 45. The operator approved the deploy at 03:17Z, and it ran at
  04:28Z.
- **What:** `main` at `a79bcdca`, clean. Its code tree is the one run 46
  built (`48c2f958`).
  - #416: the frozen memtable copy keeps its pages, so a freeze no longer
    waits on memory compaction (2.4 s a freeze in run 45; 136 ms mean in run
    46).
  - #417: a run's Bloom filter is sized to its records, at 10 bits each up
    to 256 MiB. It had been capped at 4 MiB, which passed 55% of absent keys
    on a bulk flush run.
  - Docs PR #418 landed right after, at 2337f1da.

  The snapshot is byte-identical to the binary in the build worktree
  `.claude/worktrees/deploy-20261010a`, which is clean at `a79bcdca`, built
  at 02:47Z. Only the daemon was swapped. The helpers were judged safe as
  they were: `bmc_build_addr_hist` and `bmc_cli` link the changed UTXO code
  but never read UTXO runs.
- **Started:** 04:28:20Z, at tip 970,721. `deploy-20261009a` stopped at
  04:28:19Z.
- **Verified live,** later than the rule asks:
  - `active` with `NRestarts=0` five seconds after the start.
  - The checks that followed were refused by the session's permission
    classifier. So the next-block check was not made at the deploy, and was
    first made at 10:04Z.
  - At 10:04Z, 5.5 hours in: same pid, `NRestarts=0`, tip 970,749 equal to
    the oracle's, the hashes of 970,749 and 970,730 identical to the
    oracle's, and 64 fds.
- **Restarts on the same snapshot:** none. It ran until `deploy-20261011a`,
  stopping at 2026-10-11 20:25:27Z at tip 970,980.
- **A helper changed under it.** At 2026-10-11 17:32Z, `bmc_build_addr_hist`
  in `asm/daemon/` was rebuilt in place by a build in the main checkout,
  alongside `undo_log.o`, during the B16 work. It is byte-identical to a
  build of `7f822deb`, the B16 commit on #423, which is not merged. The
  daemon execs it from beside the resolved binary. So from then until
  `deploy-20261024a` replaced it, production's addr-history builder was the
  #423 branch's, not main's. It is kept as
  `bmc_build_addr_hist.pre-20261024a`.
- **Rollback:** `deploy-20261009a` only until 10a's first run with a filter
  over 4 MiB was written. After that, no build before 10a is safe on this
  datadir.
  - A build before 10a reads a run's filter into a 4 MiB per-thread buffer
    whenever the mmap lookup hands a run back to the assembly path. That
    happens when a run cannot be mapped, the lookup is disabled, or a script
    is over 64 KiB. #417's `test_lsm_bloom_sized` crashes on exactly this
    when 10a's skip is removed.
  - Production's datadir now holds `utxo_run_001616.dat` (written
    2026-10-16, a 2^30-bit, 128 MiB filter) and `utxo_run_001762.dat`
    (written 2026-10-24, 16 MiB).

## 2026-10-11 20:25Z — `deploy-20261011a`: the memtable hash spread and the coinstats fold ring (PRs #419, #420)

- **What:** `main` at `fc5e56a2`.
  - #419: a transaction's outputs are spread across the memtable, tombstone
    and in-block hashes, with a faster copy and compare.
  - #420: the coinstats fold ring holds a burst of heavy blocks (64k to 512k
    records), with release/acquire fences in place of two `mfence`s a record.
  - Docs PR #421.

  The snapshot's provenance was checked on 2026-10-24: a rebuild of
  `fc5e56a2` matches it byte for byte except the compiler's `__DATE__` and
  `__TIME__` strings (20:25:09 on Oct 11), a pointer to them, and the build
  ID. `.text` and `.data` are identical. It carries none of B15 or B16
  (#423, unmerged).
- **Started:** 20:25:29Z, at tip 970,980. No verification record was kept for
  this deploy. The log shows the tip advancing on it from 970,980 to 972,729.
- **Restarts on the same snapshot** (`bmcbitcoind.live` was not relinked
  between 10-11 and 10-24):
  - 20:38Z and 20:39Z on 10-11;
  - 01:32Z to 01:33Z and 01:40Z on 10-12;
  - 10-20, stopped 17:34Z and started 19:46Z.

  The reasons are not recorded here.
- **Stopped:** 2026-10-23 06:56Z at 972,729, by the operator, for the duration
  of the 2026-10-23 security review and its fixes.
- **Helpers:** not replaced. From 10-11 17:32Z, before this deploy,
  `bmc_build_addr_hist` was the #423 branch's build (see `deploy-20261010a`),
  so this deploy ran with it too.
- **Rollback:** `deploy-20261010a` only. Correction, 2026-10-24: this entry
  first also named `deploy-20261007a`. That is not safe: this datadir holds
  runs whose Bloom filters are over 4 MiB, and builds before 10a cannot read
  them (see 10a's rollback note).

## 2026-10-24 00:54Z — `deploy-20261024a`: the 2026-10-23 security review and its fixes (PRs #424–#436)

- **Why:** the 2026-10-23 review found 9 HIGH findings, five of them
  consensus splits from Core. Formal verification then found a critical
  UTXO-store durability hole (STO-E), and two boot checks that had been dead
  since 2026-09-05. Production was down from 10-23 06:56Z until this deploy.
  The full account is `docs/history/2026-10-23-the-review/`.
- **What:** `main` at `d8d7f32c`.
  - The twelve fix PRs #424–#435, merged in order. Their code tree is
    byte-identical to the integration build that passed the full gate (474
    tests, gate-log audit clean) and a from-genesis mainnet sync: PASS at
    972,848, MuHash identical to Core v31.1's.
  - Docs PR #436.

  Built in a clean worktree at the merge commit, with no compiler warnings.
- **Helpers replaced as well.** The daemon execs its index builders from
  beside the resolved binary, and main changes several of them (the addr_hist
  merge, the index-run header checks, exec with fds 0–2 only).
  `bmc_build_tx_index`, `bmc_build_txospender_index`, `bmc_build_addr_hist`,
  `bmc_build_coinstats_hist` and `bmc_merge_index_runs` in `asm/daemon/` are
  main's. The ones they replaced are kept as `<name>.pre-20261024a`. The
  replaced `bmc_build_addr_hist` was the #423 branch's build, not main's (see
  `deploy-20261010a`).
- **Wallet** files were copied before the deploy, with the daemon stopped,
  since the wallet code changed (CRY-1..8).
- **Started:** 00:54:45Z, at tip 972,729. `bitcoin.conf` loaded with no error
  under the new Core-grammar reader (18 settings).
- **Verified live:**
  - Caught up to the oracle's tip, 972,854, by 00:57:03Z, hash-identical.
  - New block 972,855 applied at 01:07:50Z, hash-identical to the Core v31.1
    oracle's (`00000000000000000001ee4e278473b9d30b596b458d53e8075348a3bcdd8e5a`).
    The heartbeat then read `tip=972855`.
  - `NRestarts=0` and `active` at 19 minutes; no `[crash]` line.
  - fd count flat at 139–140 across facade traffic.
  - mempool backend and Esplora facade traffic back. The backend logged errors
    only while the node was starting (00:55Z).
- **Behaviour changes** are listed in Appendix B of the review. In short:
  - config errors are fatal at boot;
  - Tor needs SAFECOOKIE;
  - no wildcard CORS on Esplora;
  - unknown-witness spends are non-standard;
  - no reorg depth cap;
  - a store that will not reload halts the boot;
  - about 2 extra syncs per block at the tip.
- **Rollback:** relink to `deploy-20261011a` AND restore the five
  `.pre-20261024a` helpers. Rolling back reopens every finding fixed here,
  including the dead UTX-2/UTX-6 boot checks. Going by the diff, no on-disk
  format changed: the store changes add syncs, order them and tighten the
  readers. A boot of 11a on a datadir this build has written was not tested.

## 2026-10-25 02:08Z — `deploy-20261025a`: the review's pre-existing issues, and two the end-to-end test found (PR #444)

- **What:** `main` at `1aa903a8`.
  - #444 fixes the issues the 2026-10-23 review listed as pre-existing and
    left open, plus two that `validation/serve_rules_regtest_e2e.sh` found.
    That script passes 8/8 against Core v31.1 on regtest with the change and
    4/8 without it. #444's merge tree is identical to the branch tip that
    passed the full gate (477 tests, gate-log audit clean). No mainnet sync
    from genesis was run on it.
  - Docs PR #445.

  Built in a clean worktree at the merge commit, with no compiler warnings.
- **Helpers not replaced.** The five index builders the daemon execs came out
  byte-identical to the live ones from `deploy-20261024a`, so only the daemon
  binary changed.
- **Wallet** files were copied before the deploy. The wallet code did not
  change.
- **Started:** 02:08:32Z, at tip 973,002. RPC came up at 02:09:30Z already at
  the oracle's tip, with the same hash.
- **Verified live:**
  - New block 973,003 applied at 02:12:03Z, hash-identical to the Core v31.1
    oracle's (`000000000000000000003aa8353d32dc86610c55fdf05b57b535d63ffa5343ec`).
    The heartbeat then read `tip=973003`.
  - `NRestarts=0` and `active` at 10 minutes; no `[crash]` line; 10/10 peers.
  - fd count at 62.
  - RPC and Esplora facade clients back: 104 recent connections on 8331 and
    54 on 3005.
- **Behaviour changes:**
  - a `getheaders` whose chain is below `-minimumchainwork` gets an empty
    `headers` reply, unless the peer has the download permission;
  - a block older than 5 blocks deep, or any block while the tip is more than
    20 block intervals old, is sent as a full block, not a compact one, and
    the compact path checks the block's hash first (STO-10);
  - the serve child checks locator hits and the stop hash against the
    header index on disk, so a stale index can no longer pick the fork point;
  - a torn `mempool.dat` keeps the transactions read before the error, as
    Core's does;
  - an idle inbound peer is told about a new block when it arrives, not at
    its next ping;
  - disconnecting a block with an OP_RETURN output no longer logs a false
    "ALREADY ABSENT" warning (every segwit reorg logged one);
  - a failed log open is reported as a failure.
- **Rollback:** relink to `deploy-20261024a`; the helpers are unchanged.
  Going by the diff, no on-disk format changed.

## 2026-10-25 19:46Z — `deploy-20261025b`: the low-memory mode (off) and three serve/worker fixes (PRs #446, #449)

- **What:** `main` at `1c259a7f`.
  - #446: `bmc.lsmreads=pread` and `bmc.dropappends=1`, an opt-in
    low-memory mode, both off by default. Run 51 synced from genesis with
    both on, on #446's branch before main was merged in (PASS at 973,026).
  - #449: the reorg probe's silence window is 35 s, above the 30 s between
    probes; a reorg that ends at the same height is announced at once;
    `importmempool` answers as Core does. `serve_rules_regtest_e2e.sh`
    passes 9/9 against Core v31.1 on regtest (8/9 on `deploy-20261025a`),
    and its reorg step takes 32 s against 122 s. No mainnet sync from
    genesis was run on #449.
  - Docs PRs #447 and #448.

  Built from clean (`make -B`) in a worktree at the merge commit, with no
  compiler warnings. The config line reads `lsmreads=mmap dropappends=0`.
- **One helper replaced.** `bmc_build_addr_hist` links `undo_log.o` and the
  UTXO store objects, which #446 changed, so main's build differs from the
  live one. It is main's now; the one it replaced is kept as
  `bmc_build_addr_hist.pre-20261025b`. The other four exec'd helpers were
  byte-identical.
- **Wallet** files were copied before the deploy. The wallet code did not
  change.
- **Started:** 19:46:44Z, at tip 973,116. RPC came up at 19:47:42Z.
- **Verified live:**
  - New block 973,117 applied at 19:52:09Z, hash-identical to the Core v31.1
    oracle's (`0000000000000000000176d8e3b631c730c67f101137920e4fb4ca02a52a80b0`).
    973,122 matched the oracle at 20:18Z.
  - `NRestarts=0` and `active` at 10 and 31 minutes; no `[crash]` line.
  - fd count at 65–68.
  - RPC and Esplora facade clients back: 102 recent connections on 8331 and
    53 on 3005.
  - Outbound peers: 7 live legs from 20 minutes on, against 9–10 after the
    02:08Z boot. In the first 17 minutes 82 outbound dials failed (mostly
    10 s connect timeouts) against 41 after that boot, and each failed
    address waits 10 minutes before it is tried again. The dial and leg code
    did not change, and no reorg probe ran in the first 31 minutes.
- **Behaviour changes:**
  - a reorg that replaces the block at the tip's height is announced to
    connected peers when it happens, not with the next block;
  - the reorg probe is deferred only after 35 s with nothing received on
    any leg (was 20 s);
  - `importmempool` is refused during initial block download (-10), and a
    file it cannot read is -1 "Unable to import mempool file, see debug.log
    for details.", the reason in the log.
- **Rollback:** relink to `deploy-20261025a` AND restore
  `bmc_build_addr_hist.pre-20261025b`. Going by the diff, no on-disk format
  changed: with the two knobs off the stores are read and written as before.

## 2026-11-05 00:20Z — `deploy-20261105a`: Lightning backend support (PR #451)

- **What:** `main` at `695fbb8f` (PR #451).
  - `echo`, `echojson`, `echoipc`, byte-identical to Core v31.1
    (`validation/echo_core_diff.py`). Core Lightning's bcli calls `echo`
    first.
  - `getnetworkinfo`: `version` 310100 and `subversion`
    `/Satoshi:31.1.0(BitcoinMachineCode:0.0.1)/`. RPC only; the P2P user
    agent and `bmcgetcapabilities` still say `/BitcoinMachineCode:0.0.1/`.
  - `getblockheader` answers for a block a reorg or `invalidateblock`
    removed, with `confirmations: -1` (`validation/stale_header_core_diff.py`,
    18 of 18 identical to v31.1). The fork tree's file is now
    `headers_forks2.dat`, version 2, with the full header.
  - `validation/lightning_regtest_e2e.py` (LND v0.21.6-beta and CLN v26.06.9
    on regtest, bmc their only backend) passes every phase, a reorg included.

  Built from clean (`make -B`) in a worktree at the merge commit, with no
  compiler warnings; the binary reports `bmc_build_commit` 695fbb8f, not
  dirty.
- **Helpers:** all five exec'd helpers were byte-identical to the live ones;
  none was replaced.
- **Wallet** files were copied before the deploy. The wallet code did not
  change.
- **Started:** 00:20:49Z, at tip 974,602 (= the oracle). RPC came up at
  00:21:38Z.
- **Verified live:**
  - New block 974,603 applied at 00:30:50Z in 0.15 s, hash-identical to the
    Core v31.1 oracle's
    (`000000000000000000004a21955eeae61fc9dda557c155fac9de6b47804cb8b1`);
    the heartbeat reads `tip=974603` at 00:31:49Z.
  - `NRestarts=0` and `active` at 10 minutes; no `[crash]` line; 60 fds.
  - RPC and Esplora facade clients back (363 TIME-WAIT sockets on 8331/3005
    at 11 minutes).
  - `getnetworkinfo` answers `version` 310100 and the new `subversion`;
    `echo` answers.
- **Found before the deploy, not caused by it:** the previous process was
  OOM-killed on 2026-11-03 at 19:53Z at the 64 GiB cgroup limit (33 GB of
  it page tables), after a ~70 h stall from 2026-10-30 22:48Z in which it
  applied almost nothing and logged nothing. Under investigation; a read-only
  memory sampler runs beside production.
- **Rollback:** relink to `deploy-20261025b`. The only on-disk change is the
  new `headers_forks2.dat`, which the older build does not read; production
  had no `headers_forks.dat`, so there is nothing to restore.

## 2026-11-05 02:07Z — `deploy-20261105b`: the macOS port merged into main (PR #453)

- **What:** `main` at `3aed07af`: `bmc_osx` merged into main (PR #453). Most
  of it is `port/osx/`; the shared code the x86 daemon builds changed too
  (RPC reply and memory handling in `rpc_node.c`, `rpc_server.c` and
  `rpc_json.c`; download slots and sync strikes in `daemon/main.c`; the
  mempool lock's wait log; `utxo_live.c`; ZMQ; the crash trace), and the
  pre-push hook also checks added file content.
- **Found merging it:** `tests/test_mempool_lock_log`'s convoy section hung the
  x86 gate (it relies on the Mac lock's fair handoff; Linux's process-shared
  mutex let the convoy starve the waiter for over four minutes). It is now
  Mac-only, as `test_mempool_lock_fair` already was (a47a5dd1, on
  `bmc_osx`).
- **Checked before the merge, on the merge tree (`4884df1f`, the tree of
  `3aed07af`):** `make test` passes; against Core v31.1 on regtest
  `echo_core_diff.py` 41/41, `stale_header_core_diff.py` 18/18,
  `config_surface_core_diff.sh` 18/18; `lightning_regtest_e2e.py` passes.
  `zmq_sequence_core_diff.py` matches Core's stream through its add, RBF and
  block phases and then stops at `invalidateblock` -5, exactly as it does on
  `deploy-20261105a` (the open `headers.dat` defect in
  `docs/FEATURE_GAPS.md`).
- Built from clean (`make -B`) in a worktree at the merge commit, with no
  compiler warnings; `bmc_build_commit` 3aed07af, not dirty. All five
  exec'd helpers were byte-identical; none was replaced. Wallet files were
  copied first.
- **Started:** 02:07:00Z at tip 974,612 (= the oracle). RPC came up at
  02:07:53Z.
- **Verified live:**
  - New block 974,613 applied at 02:17:42Z in 0.10 s, hash-identical to the
    Core v31.1 oracle's
    (`0000000000000000000077d857001b32894cd4ef78ac623af14150e524296140`);
    the heartbeat reads `tip=974613` at 02:18:16Z.
  - `NRestarts=0` and `active` at 10 minutes; no `[crash]` line; 59 fds;
    11 of 12 peers.
  - RPC and Esplora clients back (211 TIME-WAIT sockets on 8331/3005).
- **Rollback:** relink to `deploy-20261105a`. No on-disk format changed.

## 2026-11-05 05:48Z — `deploy-20261105c`: the index builders raise their open-file limit (PRs #458, #459)

- **What:** `main` at `4c7bbaed`. #458 makes the Mac daemon build `-Wall
  -Werror` and fixes its warnings; on x86 every file it touched compiles to
  the same instructions (`main.c` differs only in `__LINE__` constants).
  #459 has the five index builders raise their soft `RLIMIT_NOFILE` to the
  number of bucket files they hold (`daemon/fd_limit.h`); on this box the
  soft limit already covers it, so they behave as before.
- **Checked before the merge:** `make test` passes on x86; the Mac's full
  suite on a fresh clone gives 448 PASS, 16 SKIP, 16 N/A, 0 FAIL.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit; `bmc_build_commit` 4c7bbaed. Four
  exec'd helpers differed and were replaced (`bmc_build_addr_hist`,
  `bmc_build_coinstats_hist`, `bmc_build_tx_index`,
  `bmc_build_txospender_index`); the old ones are kept as
  `<name>.pre-20261105c`. `bmc_merge_index_runs` was byte-identical. Wallet
  files were copied first.
- **Started:** 05:48:58Z at tip 974,629 (= the oracle). RPC came up at
  05:49:50Z.
- **Verified live:**
  - New block 974,630 applied with the Core v31.1 oracle's hash
    (`000000000000000000010b513015734a19832b2564c76fdbd7704ca0a15ed439`);
    the heartbeat reads `tip=974630` at 06:10:07Z.
  - `NRestarts=0` and `active` at 21 minutes; no `[crash]` line; 60 fds;
    15 of 15 peers. `MALLOC_ARENA_MAX=4` is in the process environment.
- **Rollback:** relink to `deploy-20261105b` and restore the four
  `.pre-20261105c` helpers. No on-disk format changed.

## 2026-11-05 09:03Z — `deploy-20261105d`: mempool admission's verify pool ends the arena-heap growth (PR #461)

- **What:** `main` at `f9e8f2df`. #461 gives `txv_verify_all` (mempool
  admission's parallel input check) a persistent worker pool instead of
  creating and joining threads for every transaction with 8 or more inputs.
- **Why without the cap:** `MALLOC_ARENA_MAX=4` has contained the download
  worker's malloc arena-heap growth since 02:38Z, but the source of that
  growth is unknown. A scratch harness that verified 811 real mainnet
  transactions (5,000 calls, arenas uncapped) did not reproduce it with the
  old per-call threads either, so this deploy tests the question on the live
  node. The drop-in was set aside as
  `/etc/systemd/system/bmcbitcoind.service.d/60-malloc-arena.conf.off` from
  09:03 to 11:04Z; the processes carried no `MALLOC_ARENA_MAX`.
- **Checked before the merge:** `make test` passes on x86 (gate-log-check:
  all 480 gated tests ran); the Mac's full suite gives 448 PASS, 16 SKIP,
  16 N/A, 0 FAIL.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit. All five exec'd helpers were
  byte-identical; none was replaced. Wallet files were copied first.
- **Started:** 09:03:38Z at tip 974,650; RPC answered at 974,650 (= the
  oracle) by 09:05Z.
- **Verified live:**
  - New block 974,651 applied with the Core v31.1 oracle's hash
    (`00000000000000000001433bcbb639a213e779962c8bb0c73d49dc0756dedfe1`);
    the heartbeat reads `tip=974651` at 09:17:39Z.
  - `NRestarts=0` and `active` at 14 minutes; no `[crash]` line; 66 fds.
- **Arena heaps, uncapped (per-minute log of the worker's 64 MB-aligned
  heaps; every new worker thread logged by 5 ms polling):**
  - 28 heaps with 18 threads from 09:04 to 09:15. At 09:16 the pool started
    its 16 workers (34 threads) and the count went to 57: each persistent
    worker holds its own arena.
  - 57 heaps from 09:16 to 11:04 (1 h 48 min). VmSize went from 360.445 to
    360.458 GB and VmPTE from 33.26 to 33.49 MB. No thread was created after
    the pool's 16.
  - For comparison, the uncapped `deploy-20261105a` worker went from 208 to
    863 heap tails in its first 1.5 h, VmSize growing ~29 GB/h.
- **Result:** on the live node the per-call verify threads were the source
  of the growth, and the pool ends it. Why they grew heaps in production but
  not in the harness is still unexplained.
- **Cap restored:** the drop-in went back at 11:04:16Z (`daemon-reload`,
  restart). The processes carry `MALLOC_ARENA_MAX=4` again; it now caps the
  pool's per-worker arenas (57 heaps uncapped; 13 capped at 11:12Z with the
  pool running) rather than holding back the growth. RPC answered at
  974,659 (= the oracle) at 11:04:50Z; new block 974,660 applied with the
  oracle's hash
  (`000000000000000000019a03139e7df014be6f0f36809953b41e592c18bf8629`) by
  11:08:26Z. `NRestarts=0` and `active` at 11 minutes; no `[crash]` line;
  65 fds.
- **Rollback:** relink to `deploy-20261105c`. No on-disk format changed.
- **Correction (2026-11-06):** the **Result** above names the wrong cause.
  The growth was a leak of the verify threads' per-thread scratch, not the
  per-call threads as such. Until `ae2085f0` ("BMC_TLS_BUF scratch is freed
  at thread exit", 2026-10-08) no `BMC_TLS_BUF` buffer was ever freed, and
  each per-call verify thread allocated the interpreter's scratch set
  (midstate, offset tables, stacks, work space) and exited without freeing
  it. That commit was made on `bmc_osx` and reached `main` only with the
  #453 merge (`3aed07af`), deployed as `deploy-20261105b`. So
  `deploy-20261105a`, the comparison run above, and the process
  OOM-killed on 2026-11-03 both ran without it; `deploy-20261105b`, `-c` and
  this deploy all had it. The leaked blocks filled 64 MB arena heaps but
  were mostly never touched, which is why address space and page tables grew
  while resident memory barely moved.
  - Regtest check (Core v31.1's wallet relays 1,000 transactions of 10
    inputs each to bmc; the arena heaps of every bmc process are sampled):
    on `deploy-20261105a` the admitting process went from 0 to 1,335 heaps
    and from 4.8 to 88.2 GB of address space (about 8.3 MB per verify
    thread). On `deploy-20261105c` (the fix, still a thread per call) it
    held 1-2 heaps. On this deploy (the fix and the pool) it held 18 heaps,
    the pool's own arenas. All three stayed flat once admissions stopped.
  - So neither the pool nor `MALLOC_ARENA_MAX=4` ended the growth; the fix
    already running since `deploy-20261105b` did. The pool remains worth
    having, since it avoids creating up to 16 threads per such transaction.
    The scratch harness mentioned under **Why without the cap** was flat
    because it was built after #453.

## 2026-11-05 23:48Z — `deploy-20261105e`: the header mirror is seeded from the archive and no longer leaks descriptors (PR #464)

- **What:** `main` at `7e36dad5`. #464 fixes two defects in the worker's
  `headers.dat` (the best-header mirror):
  - An empty mirror was never seeded on a node that follows its peers
    block by block, so `invalidateblock`, which finds its block in that
    file, answered -5 "Block not found" there. The top-up now seeds an
    empty mirror from the archive when block 0 is the chain's genesis.
    Production's mainnet mirror was already current and takes the
    unchanged path.
  - `hst_init` opened `headers.dat` without closing the descriptor
    already held, and the top-up re-inits once per stored block. The
    `deploy-20261105d` worker held 65 descriptors on `headers.dat` after
    65 blocks (soft limit 1024: about a week). The leak dates from
    2026-09-01; earlier processes were restarted before reaching the
    limit.
- **Checked before the merge:** `make test` passes on x86 (gate-log-check:
  all 480 gated tests ran). On regtest against Core v31.1, 40 blocks mined
  one at a time: 46 records and 0 leaked descriptors, against 0 and 41 on
  the previous `main`; `invalidateblock` works.
  `validation/zmq_sequence_core_diff.py`: 51 passed, 0 failed.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit. All five exec'd helpers were
  byte-identical; none was replaced. Wallet files were copied first.
  `MALLOC_ARENA_MAX=4` stays in place.
- **Started:** 23:48:26Z at tip 974,730 (= the oracle); RPC answered at
  974,730 by 23:49:16Z.
- **Verified live:**
  - New block 974,731 applied with the Core v31.1 oracle's hash
    (`00000000000000000001084cb696acb26ece868dfa0746ce617f3f6732016349`)
    at 23:50:33Z, and 974,732 at 23:51:51Z. Each logged
    `[dl] header mirror +1 from the archive`.
  - `NRestarts=0` and `active` at 11 minutes; no `[crash]` line.
  - No process holds a descriptor on `headers.dat` after two new blocks
    (the previous build kept one per block).
- **Rollback:** relink to `deploy-20261105d`. No on-disk format changed;
  that build leaks one descriptor per block again.

## 2026-11-06 01:39Z — `deploy-20261106a`: feelers dial and send the node's own version (PR #468; also #466)

- **What:** `main` at `1fd25f28`.
  - #468: feelers and `seednode` gathering send the node's own version
    (`node_make_version`), not hand-built `/Satoshi:25.0.0/` and
    `/Satoshi:0.18.0/` ones; feelers parse the candidate pool's
    `a.b.c.d:port` (they handed it to `inet_pton` and never dialed:
    23,687 feelers in the logs from 2026-09-27, 0 alive), send fRelay=0
    as Core's do, and mark a live address tried; seednode dials its
    configured port or the chain's default (it dialed 8333 on every
    chain); a dead duplicate block-relay-only dialer is removed (the
    block-relay-only legs that run are the dial helpers', unchanged).
  - #466: the ZMQ publisher listens with a backlog of 100 (was 8) and
    keeps its handshake deadline in milliseconds. Production has no ZMQ
    subscribers (none before the restart either); the publishers bound
    as before.
  - #467 changes a test only.
- **Checked before the merge:** `make test` passes on x86 (gate-log-check:
  all 480 gated tests ran); on the Mac the daemon builds with `-Werror`
  and the affected tests pass. On regtest against Core v31.1 the
  previous build's seednode never reached Core; this one does, and Core
  logs `/BitcoinMachineCode:0.0.1/`, our listen port and txrelay=1.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit. All five exec'd helpers were
  byte-identical; none was replaced. Wallet files were copied first.
  `MALLOC_ARENA_MAX=4` stays in place.
- **Started:** 01:39:55Z at tip 974,747 (= the oracle); RPC answered at
  974,747 by 01:40:48Z.
- **Verified live:**
  - New block 974,748 applied with the Core v31.1 oracle's hash
    (`00000000000000000000e3d5e1830f188e345e1d5e608b45911b0f075dfc09d3`)
    at 02:09:06Z (the network found no block for 29 minutes after the
    restart).
  - `NRestarts=0` and `active` at 29 minutes; no `[crash]` line.
  - The first live feelers in any production log: 4 alive and 11 dead
    by 02:09Z, the first `38.42.215.212:8333 -> alive` at 01:55:08Z. The
    dead ones are book entries that do not answer; the same code reports
    a connected peer alive when run against it directly.
  - Block-relay-only legs still dialled by the dial helpers (2 of 2).
- **Rollback:** relink to `deploy-20261105e`. No on-disk format changed.

## 2026-11-06 02:52Z — `deploy-20261106b`: named JSON-RPC arguments for every method (PR #470)

- **What:** `main` at `c8691439`. #470 converts a JSON-RPC `params` object
  (`bitcoin-cli -named`) to positions for every method, by Core's
  `transformNamedArguments` rules, before the lock class is chosen and the
  method dispatched. Until now only `echo` converted names; every other
  handler got the object unconverted. Each method's argument names are
  `asm/rpc_argnames.h`, generated from Core v31.1's help (170 methods). A
  method Core does not have keeps its object. One behavior change for
  every method: `params` that is neither an array nor an object answers
  -32600, as Core's request parser does (it did for `echo` only).
- **Checked before the merge:** `make test` passes on x86 (gate-log-check:
  all 480 gated tests ran); on the Mac the four RPC tests pass.
  `validation/named_args_core_diff.py` against v31.1: 40 cases, all match
  (38 fail on the previous build); `validation/echo_core_diff.py`: 41 of
  41.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit. All five exec'd helpers were
  byte-identical; none was replaced. Wallet files were copied first.
  `MALLOC_ARENA_MAX=4` stays in place.
- **Started:** 02:52:27Z at tip 974,753 (= the oracle); RPC answered at
  974,753 by 02:53:03Z. `bitcoin-cli -named getblockhash height=974753`
  against the node gave the oracle's hash, and an unknown name (`bogus=2`)
  answered -8, as Core does.
- **Verified live:**
  - New block 974,754 applied with the Core v31.1 oracle's hash
    (`000000000000000000002c54a1dd34bb136209c90439e92bd1d4600c3911b417`)
    at 03:25:04Z (the network found no block for 32 minutes after the
    restart).
  - `NRestarts=0` and `active` at 33 minutes; no `[crash]` line.
  - Feelers: 8 alive and 8 dead since the restart.
- **Rollback:** relink to `deploy-20261106a`. No on-disk format changed.

## 2026-11-06 04:49Z — `deploy-20261106c`: mempool entries report the height they entered at (PR #472)

- **What:** `main` at `67ab5366`. #472: `getmempoolentry`'s `height`, and
  the same field in verbose `getrawmempool` and the verbose ancestor and
  descendant calls, was the constant 0. It is now the chain height when the
  transaction entered the pool, as Core's; a `mempool.dat` reload enters at
  the height then. The accept path records the connected tip beside the
  arrival time in the table every accepting process shares.
- **Checked before the merge:** `make test` passes on x86 (gate-log-check:
  all 480 gated tests ran); on the Mac `test_mempool_shared`,
  `test_mempool_persist` and `test_rpc_node` pass. On regtest against Core
  v31.1 the heights agree at entry, across an empty block and after each
  node's own reload; the previous build reported 0 throughout.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit. All five exec'd helpers were
  byte-identical; none was replaced. Wallet files were copied first.
  `MALLOC_ARENA_MAX=4` stays in place.
- **Started:** 04:49:25Z at tip 974,761 (= the oracle); RPC answered at
  974,761 by 04:50:15Z. Before the restart a sampled entry read
  `height=0`; the entries reloaded from `mempool.dat` read 974,761, the
  tip at the reload.
- **Verified live:**
  - New block 974,762 applied with the Core v31.1 oracle's hash
    (`000000000000000000018c9441a61c9c2b0724683c2c2e7aedf14ff75cbb0cf3`)
    by 04:53:02Z.
  - `NRestarts=0` and `active` at 12 minutes; no `[crash]` line.
  - Entry heights against the oracle's mempool: of the 2,116 transactions
    in both pools that the oracle entered at 974,762, bmc reports 974,762
    for 2,113. The other 3 read 974,761 on bmc: accepted in the moment
    before bmc connected the block the oracle had already connected.
- **Rollback:** relink to `deploy-20261106b`. No on-disk format changed.

## 2026-11-06 09:03Z — `deploy-20261106d`: Linux's pool lock lets a woken waiter in first (PR #474)

- **What:** `main` at `7eb6dd2d`. #474: the mempool's pool lock on Linux is
  a process-shared robust `pthread_mutex`, and glibc's lets the unlocking
  thread take it straight back ahead of the waiter it just woke. A thread
  that arrives while others are already waiting now sleeps until somebody
  else takes the lock, or 1 ms, before it locks: a futex on a take count in
  the shared lock page, bumped and woken by each take. This ports the fix
  the Mac's lock has carried since 2026-10-09. The wait is bounded, so it is
  not a queue and cannot wedge, and the mutex keeps its robustness.
- **Checked before the merge:** `make test` passes on x86 (gate-log-check:
  all 480 gated tests ran). `test_mempool_lock_fair`, which now runs on
  x86 for the first time, measured the longest wait at 4.7-8.0 s before the
  fix and 1.8-2.1 ms after (five runs each). `test_mempool_lock_log`'s
  convoy section, Mac-only since it hung the x86 gate on 2026-11-05, runs
  on x86: 36 of 36 in 1.3 s. On the Mac `test_mempool_lock_fair`,
  `test_mempool_lock_log` and `test_mempool_shared` pass.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit. All five exec'd helpers were
  byte-identical; none was replaced. Wallet files were copied first.
  `MALLOC_ARENA_MAX=4` stays in place.
- **Started:** 09:03:30Z at tip 974,786 (= the oracle); RPC answered at
  974,786 by 09:04:17Z.
- **Verified live:**
  - New block 974,789 applied with the Core v31.1 oracle's hash
    (`00000000000000000000208c91954fdf05bcbaf551df613c875daeed2b5504a9`)
    at 09:13:56Z.
  - `NRestarts=0` and `active` at 11 minutes; no `[crash]` line; 71 and
    43 open descriptors in the two processes; 32,076 transactions in the
    pool.
- **Rollback:** relink to `deploy-20261106c`. No on-disk format changed;
  the two fields added to the lock page live only in shared memory, which
  a restart recreates.

## 2026-11-06 14:57Z — `deploy-20261106e`: the mempool tracks the unbroadcast set, as Core does (PR #477)

- **What:** `main` at `738dbb29`. #477: `getmempoolinfo.unbroadcastcount`
  was the constant 0 and every entry's `unbroadcast` the constant false;
  `mempool.dat` was written with an empty unbroadcast set and the file's set
  was skipped on load. Now a transaction newly accepted through
  `sendrawtransaction` without `-privatebroadcast` (the wallet's broadcasts
  included) joins the set; it leaves when a peer fetches it with `getdata`
  and is sent it (on the worker's serve path and the inbound children's) or
  when it leaves the pool. The worker announces whatever is still in the
  set again every 10-15 minutes. `mempool.dat` carries the set in Core's
  order; the startup load applies it, `importmempool` only with
  `apply_unbroadcast_set`.
- **Checked before the merge:** `validation/unbroadcast_core_diff.py`
  (new) runs bmc and a second Core v31.1 against one Core v31.1 peer on
  regtest: 27 of 27 checks equal to Core, both reattempts cleared within
  780 s; `deploy-20261106d` fails 10 of 27. `make test` passes on x86
  (gate-log-check: all 480 gated tests ran); the new checks in
  `test_mempool_shared`, `test_mempool_persist`, `test_serve` and
  `test_tx_relay` each fail with their rule reverted. On the Mac those four
  and `test_rpc_node` pass.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit, with no warnings. All five exec'd
  helpers were byte-identical; none was replaced. Wallet files were copied
  first. `MALLOC_ARENA_MAX=4` stays in place.
- **Started:** 14:57:03Z at tip 974,817 (= the oracle); RPC answered at
  974,817 by 14:57:55Z. The pool reload finished at 14:58:56Z: 53,732 of
  53,734 transactions, "0 waiting for initial broadcast" (the previous
  build had saved an empty set).
- **Verified live:**
  - New block 974,818 applied with the Core v31.1 oracle's hash
    (`00000000000000000001cae82cf8a52feba66f9d138b85ccf3d5fe80bce66368`)
    at 15:15:11Z.
  - `NRestarts=0` and `active` at 18 minutes; no `[crash]` line; 50 open
    descriptors in the main process; 10 peers.
- **Found, not fixed:** a reload from `mempool.dat` still announces every
  reloaded transaction to peers; Core announces none of them. Recorded in
  `docs/FEATURE_GAPS.md`.
- **Rollback:** relink to `deploy-20261106d`. It reads `mempool.dat` as
  before and skips the unbroadcast section; it writes the section empty.

## 2026-11-06 16:31Z — `deploy-20261106f`: a `mempool.dat` load announces nothing, as Core's does (PR #479)

- **What:** `main` at `f8fb869f`. #479: the startup load and
  `importmempool` re-submitted every `mempool.dat` entry through the
  `sendrawtransaction` channel, whose accept queued an announcement on every
  outbound leg and put the accept on the ring every inbound peer reads (the
  09:04Z boot queued 37,200). An entry already in the pool was announced
  again and counted as admitted. Core's `LoadMempool` admits through
  `AcceptToMemoryPool` and never calls `RelayTransaction`. The loader now
  stages with `tx_submit_norelay`; the worker admits those entries through
  `txsub_accept_quiet`, which queues nothing for the legs and keeps the
  accept off the announce ring. An entry already in the pool stays -27 and
  is counted as already there, which `importmempool`'s log line now prints.
- **Checked before the merge:** `validation/reload_announce_core_diff.py`
  (new) runs bmc and a second Core v31.1 with a Core peer on their outbound
  leg and a Core observer on their inbound side, both logging every `inv`:
  32 of 32 checks equal to Core, including a control in which each
  subject's own `sendrawtransaction` reaches both peers; `deploy-20261106e`
  fails 3 (60 invs to each peer after an `importmempool`, 60 again to the
  outbound peer after a second one). `make test` passes on x86
  (gate-log-check: all 480 gated tests ran); `test_tx_submit`'s new checks
  fail with either half of the fix reverted. On the Mac `test_tx_submit`,
  `test_tx_relay`, `test_mempool_persist` and `test_rpc_node` pass.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit, with no warnings. All five exec'd
  helpers were byte-identical; none was replaced. Wallet files were copied
  first. `MALLOC_ARENA_MAX=4` stays in place.
- **Started:** 16:31:54Z at tip 974,824 (= the oracle); RPC up at
  16:32:45Z. The pool reload finished at 16:33:55Z: 59,761 of 59,761
  transactions, and no "queued for announcement" line (the 14:57Z boot
  logged one during its reload).
- **Verified live:**
  - New block 974,825 applied with the Core v31.1 oracle's hash
    (`000000000000000000007df6a841e4115f926510966dbf7864cb9cabcfd9c060`)
    at 16:35:24Z.
  - `NRestarts=0` and `active` at 10.5 minutes; no `[crash]` line; 62 open
    descriptors in the main process. Peers: 5 at 10 minutes, 7 at 18
    (10 at 18 minutes after the 14:57Z start).
- **Rollback:** relink to `deploy-20261106e`. No on-disk format changed.

## 2026-11-06 18:06Z — `deploy-20261106g`: systemd's watchdog, fed while the download worker progresses (PR #481)

- **What:** `main` at `a440e37a`. #481: a dead worker already restarted
  the unit; a worker alive but stuck never did (2026-10-19, 42 minutes in
  one ZMQ loop; 2026-10-30 to 11-02, about 3.6 days under memory
  throttling, the unit "active" throughout). With `WatchdogSec=` set, the
  serve parent now sends systemd `WATCHDOG=1` only while the worker's
  progress stamp moves (each rotation of its loop, each block of a
  catch-up pass, each status tick of the parallel downloader). On a timeout
  systemd sends `SIGABRT` to every process in the unit, each logs its
  `[crash]` stack, and `Restart=on-failure` restarts it.
- **Checked before the merge:** `tests/test_sd_watchdog` (new, 26 checks;
  14 on the Mac, where it stays off). `validation/watchdog_regtest_e2e.py`
  (new) under a real systemd user unit with `WatchdogSec=20s`: a healthy
  node stayed active for 5 timeouts while following new blocks, and with
  only the worker frozen systemd fired 23.7 s later with `Result=watchdog`.
  The previous build is killed while healthy under the same unit (it never
  pings); a mutation that pings regardless of the stamp fails both checks.
  `make test` passes on x86 (gate-log-check: all 481 gated tests ran). A
  first gate run failed `test_dlc_interleave`'s timed idle-tick check once
  (572 of 599); it passed 29 runs on the branch and 29 on `main`, and the
  rerun gate. The Mac daemon builds.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit, with no warnings. All five exec'd
  helpers were byte-identical; none was replaced. Wallet files were copied
  first. `MALLOC_ARENA_MAX=4` stays in place.
- **Unit:** new drop-in `bmcbitcoind.service.d/70-watchdog.conf` with
  `WatchdogSec=10min`, installed with `daemon-reload` in the same step as
  the relink and restart (an older binary never pings, so the drop-in must
  never precede the build). systemd reports `WatchdogUSec=10min`,
  `NotifyAccess=main`.
- **Started:** 18:06:15Z at tip 974,833 (= the oracle). The log's
  `[watchdog] systemd watchdog 600s` line came at 18:07:04Z, with the
  worker's fork; RPC answered at 974,833 by 18:07:07Z.
- **Verified live:**
  - `NRestarts=0` and `active` at 11 minutes, past one full watchdog
    period, with systemd's `WatchdogTimestamp` advancing (18:17:04Z, then
    18:24:35Z); no `[crash]` line; 51 open descriptors in the main process;
    13 peers.
  - New block 974,834 applied with the Core v31.1 oracle's hash
    (`00000000000000000001d8c20c7e8a71baaaab7baaf2c1088aba074c62b18c8b`)
    at 18:24:43Z.
- **Rollback:** remove `70-watchdog.conf` and `daemon-reload` FIRST, then
  relink to `deploy-20261106f` and restart. Relinking with the drop-in in
  place gets the older build killed ten minutes after it starts.

## 2026-11-07 01:39Z — `deploy-20261107a`: one fetch per block across the legs' pass helpers (PR #485)

- **What:** `main` at `4363bdfd`. #485: since 2026-09-10 each leg's sync
  pass runs in a forked helper, and the table that keeps one request per
  block across the legs was a private copy in each helper, so concurrent
  passes fetched the same block; a pass that ran after a sibling had stored
  it fetched all of its transactions again. Production's log of 2026-11-06
  12:12-23:10Z: 4 of 58 compact blocks reconstructed by passes on 2 to 7
  legs, 14,878 KB of `getblocktxn` for blocks already fetched against
  1,345 KB for the first reconstructions. The table now lives in a
  `MAP_SHARED` mapping behind a lock any process can take, and a stored
  block is refused to every leg for 120 s.
- **Checked before the merge:** `tests/test_inflight` (15 -> 31 checks,
  including a cross-process sibling check with a private-table control,
  an 8-process race, and a dead lock holder; with the lock disabled the
  race check fails 5 of 5 runs). `validation/dup_fetch_regtest_e2e.py`
  (new, four Core v31.1 regtest legs): 6 payloads for 6 blocks with the
  fix, against 15 (all legs direct) and 11 (three legs delayed 1.5 s) on
  `deploy-20261106g`; without the stored marks, 12 for 6 delayed.
  `make test` passes on x86 (481 tests); a first gate run failed
  `test_stop_waits_for_worker`, which fails on `main` too (2 of 8 runs).
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit, with no warnings. All five exec'd
  helpers were byte-identical; none was replaced. Wallet files were copied
  first. `MALLOC_ARENA_MAX=4` and `70-watchdog.conf` stay in place.
- **Started:** 01:39:11Z at tip 974,874 (= the oracle). The `[watchdog]`
  line came at 01:39:58Z; RPC answered at 974,874 by 01:40:00Z.
- **Verified live:**
  - New block 974,875 applied with the Core v31.1 oracle's hash
    (`000000000000000000012eecf9ab36f051f0770e9d42ada81ed5bb3cfef579b3`)
    at 01:50:55Z, reconstructed once (2,818 tx, 267 fetched by
    `getblocktxn`, 175 KB).
  - `NRestarts=0` and `active` at 12 minutes, `WatchdogTimestamp`
    advancing (01:49:59Z); no `[crash]` line; 61 open descriptors in the
    main process.
  - The `[dial] memory` line reported 7 duplicate fetches avoided, 0 of
    them for an already-stored block. One compact block is not a
    measurement; the saving is to be read over hours against the 11-06 log.
- **Rollback:** relink to `deploy-20261106g` and restart (it pings the
  watchdog too, so `70-watchdog.conf` stays). No on-disk format changed.

## 2026-11-07 11:38Z — `deploy-20261107b`: per-thread buffers on first use, the validation snapshot sized to its reload, malloc_trim (PR #487)

- **What:** `main` at `e9da5ef4`. #487: three parts of the memory the
  kernel could not reclaim on `deploy-20261107a`:
  - static TLS was 13.9 MB per thread and glibc zero-fills it in every
    thread it creates (13.3 MB written in each of the serve parent's 27
    thread stacks). The `vfexec` entries (never read), the LSM bloom copy
    and the long-leaf taproot preimage are gone or made on first use;
    static TLS is 277,168 bytes.
  - the validation snapshot sized its table from `utxo.dat`'s length,
    which keeps retired WAL generations as punched-out holes, so it built
    the 2^24-slot cap (767 MB) for 4.3 MB of data. It now sizes from what
    a reload reads (the `utxo.idx` checkpoint and the WAL past its
    `log_off`), with twice that as room.
  - the serve parent and the worker call `malloc_trim(0)` every 10
    minutes, with a `[mem]` line when it returns 16 MB or more or takes
    100 ms or more.
- **Checked before the merge:** `tests/test_elf_hardening` holds every
  shipped binary's static TLS under 1 MiB (fails at 13,900,432 bytes with
  the old asm); `tests/test_txacc_snapshot_size` sizes a WAL behind a
  4 GiB hole as it does alone (2^19 slots; fails at 2^24 with the old
  sizing). `make test` passes on x86 (481 tests). Regtest, old and new
  side by side for 11 minutes: the worker's thread stacks held 11.94 MB
  written each against 0.25 MB; private anonymous memory 127.1 MB against
  10.2 MB.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit, with no warnings. The binary
  differs from the tested one only in its build time and commit strings.
  `bmc_build_addr_hist` links the changed LSM object and was replaced (the
  old one kept as `bmc_build_addr_hist.pre-20261107b`); the other four
  exec'd helpers were byte-identical. Wallet files were copied first.
  `MALLOC_ARENA_MAX=4` and `70-watchdog.conf` stay in place.
- **Started:** 11:38:47Z at tip 974,929 (= the oracle). RPC answered at
  974,929 by 11:39:24Z. Boot line: "a reload reads 2121039 bytes
  (checkpoint + WAL tail) -- sizing the validation snapshot at 2^17
  slots".
- **Verified live:**
  - New block 974,930 applied with the Core v31.1 oracle's hash
    (`00000000000000000000642ee55c6672864ce72cb64e30c7e4361845c7d453e4`)
    by 11:42:09Z.
  - `NRestarts=0` and `active` at 12 minutes; no `[crash]` line; 64 open
    descriptors in the main process.
  - First trim at 11:49:23Z: "serve: malloc_trim gave 262 MB back to the
    kernel in 13 ms".
  - The service's anonymous memory was 1,200 MB at 12 minutes up. Just
    before the restart `deploy-20261107a` held 4,083 MB after 10 hours;
    a like-for-like figure needs the same uptime.
- **Rollback:** relink to `deploy-20261107a`, restore
  `bmc_build_addr_hist.pre-20261107b`, and restart (`70-watchdog.conf`
  stays). No on-disk format changed.

## 2026-11-07 17:29Z — `deploy-20261107c`: the worker ends when the tip stops while the legs announce blocks (PR #489)

- **What:** `main` at `b3d142c1`. #489: the Mac mainnet node's stall of
  2026-11-06 kept the worker's loop turning (and so the systemd watchdog
  fed) for ten hours while no block could be fetched. A block hash
  announced on 3 distinct legs now starts a clock: if the tip has not
  moved 15 minutes later the worker warns, at 30 minutes it logs a
  `[tip] FATAL` line and exits with status 1 (the #484 path), so systemd
  restarts the unit. A block we refused since the tip last moved stands
  the watch down; a halted UTXO set is not watched. From production's log
  2026-10-05..11-07, the tip followed a 3-leg announcement in a median
  1 s and at most 610 s outside the two real stalls (10-19, 10-30), both
  of which the rule would have caught. The `[tip] ... announced block`
  line now prints the whole hash.
- **Checked before the merge:** `tests/test_tip_watch` (new, 29 checks)
  and `tests/test_announce_claim` section 9 (the real announcement
  handler, rotation check and shutdown), each revert-checked;
  `validation/dup_fetch_regtest_e2e.py` on the new binary, 12/12 with no
  warning; `make test` passes on x86 (482 tests).
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit, with no warnings. All five exec'd
  helpers were byte-identical; none was replaced. Wallet files were copied
  first. `MALLOC_ARENA_MAX=4` and `70-watchdog.conf` stay in place.
- **Before the restart:** `deploy-20261107b`, 5 h 51 m up, held 781 MB of
  anonymous memory (`deploy-20261107a` held 4,083 MB at about 10 h); its
  10-minute `malloc_trim` returned 284-452 MB each time.
- **Started:** 17:29:33Z at tip 974,955 (= the oracle). RPC answered at
  974,955 by 17:30:10Z.
- **Verified live:**
  - New block 974,956 announced at 17:31:09Z (the first full-hash `[tip]`
    line), stored 17:31:10Z and applied with the Core v31.1 oracle's hash
    (`0000000000000000000196aa0062fcd2b44eddc1d93bd17ef5ea6576c56e2d05`)
    at 17:31:11Z.
  - `NRestarts=0` and `active` at 11 minutes, `WatchdogTimestamp`
    advancing (17:40:08Z); no `[crash]`, `FATAL`, tip-watch warning or
    stand-down line; 60 open descriptors in the main process.
- **Rollback:** relink to `deploy-20261107b` and restart
  (`70-watchdog.conf` stays). No on-disk format changed.

## 2026-11-08 00:35Z — `deploy-20261108a`: genesis is seeded only into an empty index, and record 0 points at the original (PRs #490, #492)

- **What:** `main` at `6d7f074d`. #492: `archive_seed_genesis_if_empty`
  decided "empty" from the store handle's tip, which `store_init` always
  sets to -1 without reading `index.dat`, so every boot appended another
  copy of genesis (293 bytes with its frame) to the newest blk file and
  pointed index record 0 at it. That is where the boot lines `genesis
  seeded at height 0 (empty archive)` and `NOT laid out monotonically
  (first break at height 1)` came from, and why truncation and pruning
  refused to run. The seed now reads `index.dat`: an empty index is
  seeded; a record 0 that is cleared or names a later copy of genesis is
  pointed back at the original copy just before block 1 when that copy is
  intact byte for byte; otherwise nothing is written. #490: an index scan
  that fails is reported as a failure, not read as an empty index.
- **Checked before the restart (read-only):** record 0 named genesis in
  `blk05850.dat` at 5,870,665 (a re-seeded copy); record 1 named block 1
  in `blk00000.dat` at 293; the 285-byte frame at offset 0 of
  `blk00000.dat` carried the right length, magic and genesis hash.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit, with no warnings. All five exec'd
  helpers were byte-identical; none was replaced. Wallet files and the
  first two index records were copied first. `MALLOC_ARENA_MAX=4` and
  `70-watchdog.conf` stay in place.
- **Before the restart:** `deploy-20261107c`, up since 19:18:20Z on 11-07
  (the machine rebooted at 19:17Z and the unit came back by itself,
  `NRestarts=0`), tip 975,009 = the Core v31.1 oracle.
- **Started:** 00:35:18Z. At 00:35:25.632Z the boot logged `index.dat
  record 0 named a later copy of genesis (blk05850.dat at 5870665) --
  pointed back at the original in blk00000.dat at 0`; no `genesis seeded`
  line. The layout check now reports `first break at height 964924`: the
  archive has 48 out-of-order spans between 964,924 and 967,456 (catch-up
  writes of 10-07..10-08, not corruption), so truncation and pruning still
  refuse on this archive. Archive loaded at tip 975,009; RPC answered by
  00:35:26Z; `mempool.dat` reloaded 49,506 of 49,508 by 00:36:10Z.
- **Verified live:**
  - New block 975,010 announced at 00:36:26Z, stored 00:36:27.004Z and
    applied at 00:36:27.072Z with the oracle's hash
    (`000000000000000000006c876318953844d1d25fbd7dc62e901a5b97ff36c8e3`).
  - `NRestarts=0` and `active` at 10 minutes, `WatchdogTimestamp`
    advancing (00:42:56Z); no `[crash]`, `FATAL` or tip-watch line; 63 open
    descriptors in the main process; 157 recent client connections on the
    RPC and facade ports.
- **Found while checking, not caused by this deploy:** a header-hash scan
  of all 975,011 index records (frame length, magic and the double-SHA of
  the 80-byte header against the record's hash) found one bad frame:
  block 970,357, at offset 0 of `blk05793.dat`, whose first 271,787 bytes
  are concatenated HTTP JSON-RPC responses of our own server written on
  2026-10-07 (the day the thread-per-request descriptor leak exhausted the
  fd table at 16:26Z); the rest of the frame equals the oracle's block.
  `getblock` serves the garbage for that height. The repair (rewriting the
  frame from the oracle's copy) is pending; it is a separate entry.
- **Rollback:** relink to `deploy-20261107c` and restart
  (`70-watchdog.conf` stays). Record 0 now names `blk00000.dat` at 0; the
  older build re-seeds on every boot again (another appended copy, record
  0 pointed at it), which is its known behavior, not a breakage. No
  on-disk format changed.

## 2026-11-08 00:49Z — block 970,357 rewritten in place from the oracle's copy (no binary change; the cause was ST2-5, fixed 10-23)

- **What was found:** while checking `deploy-20261108a`'s record-0 repair, a
  scan of all 975,011 index records (frame length == record size, the
  network magic, and the double-SHA of the 80-byte header against the
  record's hash; read-only, seconds) found one bad frame: height 970,357,
  at offset 0 of `blk05793.dat`. Its first 271,787 bytes were two HTTP
  JSON-RPC responses of this node's own server, each written whole from
  offset 0 -- a 394-byte `getmempoolinfo` reply (its `id` is the epoch
  millisecond 2026-10-07 18:11:24Z) over the head of a 271 KB batch reply.
  From payload offset 271,779 on, the frame equalled the Core v31.1
  oracle's block byte for byte. `getblock` on 8331 served the garbage
  (version 808464928, a merkle root made of ASCII) and the chain was
  otherwise unaffected: the block had been applied correctly when it
  arrived, on 2026-10-07 at 15:45:29Z.
- **Cause, read from the build that was running then (`deploy-20261006d`,
  `b194dd01`):** `open_file` in `asm/bitcoin_store.asm` closes the handle's
  current blk descriptor N and then opens the requested file. On that build
  a failed open left N in `cur_blk_fd`. From 16:26Z that day the process was
  at 1,023 of 1,024 descriptors (the facade's per-thread lane leak, PR #402),
  so every open failed. Each handle's next `open_file` closed the stale N
  again -- by then an accepted RPC client socket -- and the open right after
  it got the number back as the current block file, `O_RDWR` at position 0.
  The RPC thread's reply went into the file. Once per failing open, hence
  two replies. This is the security audit's ST2-5, fixed on 2026-10-23
  (`58dfcd18`: the field is set to -1 right after the close, and both
  rollovers store a qword -1), with the gate test
  `tests/test_store_rollover_fd`; on production since `deploy-20261024a`.
  The same scan on the Mac node's archive found 0 bad records, and a check
  of every close site in the block store, the reader fd cache, the UTXO
  store and the C-side open paths on today's main found no other place that
  keeps a closed number.
- **Repair (data only, the daemon kept running on `deploy-20261108a`):** the
  first 2 MB of `blk05793.dat` were copied aside; then the 8-byte frame
  header (length 1,650,824, magic `f9beb4d9`) and the oracle's
  `getblock <hash> 0` bytes were written with one `pwrite` at offset 0,
  1,650,832 bytes, and the file synced. The script refused to write unless
  the index record already named that hash, file and length, and the
  untouched tail of the frame already equalled the oracle's bytes; both
  held. The index record was not changed. Block 970,358's frame follows
  intact at offset 1,650,832.
- **Verified:** `getblock <hash> 0` from this node has the same SHA-256 as
  the oracle's; verbose `getblock` agrees on the merkle root
  (`e7fd34732ec754cea0e0affeb62a988250f404c7382079e4159c757b259a425c`)
  and 4,739 transactions; the header scan now reports 0 bad records;
  `NRestarts=0`, tip = the oracle throughout.
- **Rollback:** copy the saved 2 MB head back over offset 0 of
  `blk05793.dat` -- which restores the corrupt frame, so there is no reason
  to. Nothing else changed.
- **Lesson:** a descriptor-exhaustion episode is now a reason to run the
  header scan afterwards. A header check does not prove block bodies; a
  full body scan of this archive is about 700 GB of reads and was not run.

## 2026-11-18 18:51Z — `deploy-20261118a`: shutdown decides "the download worker is gone" before the lock scan, not after (PR #498)

- **What:** `main` at `7267b494`. #498 (from the Windows port):
  `shutdown_wait_lock_released` scanned for processes holding the datadir
  lock, then, if the download worker had exited, SIGTERMed what the scan
  found as orphans. SIGCHLD can reap the worker during the scan, so a list
  taken while the worker was alive (the worker and its own exiting
  children, such as the coinstats fold worker) could be SIGTERMed as
  orphans. The flag is now read before the scan, and the next pass
  rescans. The other changes since `deploy-20261108a` (#495 a test, #496
  a comment, #497 comments and the hard-coded fallback peer of two
  standalone IBD programs) change no code linked into `bmcbitcoind`.
- **Checked before the deploy:** the x86 gate (`make -j8 test`) on the PR
  head passed with 0 failures. On Linux the window is under a millisecond,
  so two scratch builds added a 70 ms delay right after the scan call:
  `test_stop_waits_for_worker` failed 12 of 12 runs without the fix
  ("the stopping parent never counted it as a holder") and passed 12 of 12
  with it.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit, with no warnings. All five exec'd
  helpers were byte-identical; none was replaced. Wallet files were copied
  first. `MALLOC_ARENA_MAX=4` and `70-watchdog.conf` stay in place.
- **Before the restart:** `deploy-20261108a`, up since 12:00:54Z on 11-14
  (the machine rebooted at 12:00Z and the unit came back by itself,
  `NRestarts=0`), tip 976,465 = the Core v31.1 oracle. The main process
  held 259 descriptors after four days: 25 `index.dat` handles and 216 blk
  files in their read caches (at most 8 per handle), bounded, not a leak.
- **Stopped and started:** SIGTERM at 18:51:14Z; the worker exited with
  status 0 and the parent logged `datadir lock held by no other process
  (waited 0.0s)` at 18:51:15.092Z. The new process started at 18:51:15Z;
  archive loaded at tip 976,465 by 18:52:29Z, integrity OK (976,466
  entries, 0 duplicates); RPC answered at 18:52:33Z; `mempool.dat`
  reloaded 82,941 of 82,945 by 18:55:43Z.
- **Verified live:**
  - New block 976,466 stored at 19:14:40.996Z (compact block, 3,808 of
    4,025 transactions from the mempool) and applied at 19:14:41.035Z with
    the oracle's hash
    (`00000000000000000002119f50b81632142f592ff778b9dad38282605cf8c706`).
  - `NRestarts=0` and `active` at 23 minutes, `WatchdogTimestamp`
    advancing (19:15:01Z); no `[crash]`, `FATAL` or tip-watch line; 64
    open descriptors in the main process; 9 peers; clients back on the RPC
    and facade ports.
- **Rollback:** relink to `deploy-20261108a` and restart
  (`70-watchdog.conf` stays). No on-disk format changed.

## 2026-11-18 20:04Z — `deploy-20261118b`: chainwork.dat is spot-checked against the stored headers at open (PR #501)

- **What:** `main` at `f6e750c6`. #501: `reorg_chainwork_open` checks a
  sample of `chainwork.dat` records (the last 8 and 32 spread from height
  0) before fork choice uses the file. The work each record adds over the
  one below it must equal `block_work()` of that height's stored header,
  and a header is used only when it hashes to its own index record. On a
  disagreement the file is emptied and the boot's
  `reorg_chainwork_sync` rebuilds it from the headers. Suggested by the
  Windows port, where a build wrote wrong per-header work and the node
  refused a valid reorg as below `-minimumchainwork`.
- **Checked before the deploy:** the x86 gate passed with 0 failures; the
  new `test_reorg` case fails with the check reverted, and its
  corrupt-header part fails with only the hash gate removed. A read-only
  scan of all 976,471 production records against their hash-verified
  headers found 0 mismatches (167 s, about what a rebuild at boot would
  cost), and the file's chainwork equalled the oracle's at heights
  100,000, 500,000, 800,000 and 976,466.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit, with no warnings. All five exec'd
  helpers were byte-identical; none was replaced. Wallet files and a copy
  of `chainwork.dat` were saved first. `MALLOC_ARENA_MAX=4` and
  `70-watchdog.conf` stay in place.
- **Before the restart:** `deploy-20261118a`, up since 18:51Z, tip 976,476
  = the Core v31.1 oracle.
- **Stopped and started:** SIGTERM at 20:04:49Z, the first stop on #498's
  build. The worker exited with status 0 and the parent logged `datadir
  lock held by no other process (waited 0.1s)` at 20:04:49.252Z. Archive
  loaded at tip 976,476 by 20:05:28Z, integrity OK; RPC answered at
  20:05:33Z. At 20:05:43.657Z: `[chainwork] spot check: 40 of 976477
  record(s) agree with their headers`, nothing backfilled, and the file's
  existing records byte-identical to the saved copy.
- **Verified live:**
  - New block 976,477 stored at 20:05:49Z and applied at 20:05:51.620Z with
    the oracle's hash
    (`00000000000000000001b4dd5c0614901b4f97bebaaaa04302d115366e847a14`)
    and the oracle's chainwork
    (`000000000000000000000000000000000000000159860955f115ed58cfe780e8`).
  - `NRestarts=0` and `active` at 11 minutes, `WatchdogTimestamp`
    advancing (20:15:30Z); no `[crash]`, `FATAL` or tip-watch line; 60
    open descriptors in the main process; 10 peers; clients back on the RPC
    and facade ports.
- **Mempool reload:** 60,087 of 67,621 by 20:07:03Z; 7,534 refused. Block
  976,477 arrived during the reload with 7,682 transactions, of which
  7,537 were not yet in the pool, so the refusals are most likely that
  block's own transactions, whose inputs it had just spent. The line's
  per-reason counts all read 0: entries refused on a retry pass are added
  to the total without a reason (`rpc_node.c`, `mpd_retry_passes`), a
  reporting gap that predates this deploy (the 2026-10-12 reload shows 850
  the same way). Not fixed here.
- **Rollback:** relink to `deploy-20261118a` and restart
  (`70-watchdog.conf` stays). No on-disk format changed.

## 2026-11-19 23:24Z — `deploy-20261119a`: a mempool reload's refusals carry their reasons (PR #503)

- **What:** `main` at `86eac291`. #503: when a reload's retry pass admits
  nothing, `mpd_retry_passes` adds the entries still deferred to the
  refused total and to `missing-inputs`, the reason they were deferred
  for. It used to reset the total to "before the pass + still deferred",
  which gave those entries no reason and dropped any other refusal made
  during the pass from the total. That is the gap the 20261118b entry
  above left open.
- **Checked before the deploy:** the x86 gate passed with 0 failures. The
  new `test_mempool_load_partial` case (1 accepted, 2 refused for missing
  inputs on every attempt, 1 refused for missing inputs and then on policy)
  fails 3 of its 7 checks without the fix: 2 refused, 0 missing, 1 policy.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit, with no warnings. All five exec'd
  helpers were byte-identical; none was replaced. Wallet files were saved
  first. `MALLOC_ARENA_MAX=4` and `70-watchdog.conf` stay in place.
- **Before the restart:** `deploy-20261118b`, up since 2026-11-18 20:04Z
  (27 h), tip 976,652 = the Core v31.1 oracle.
- **Stopped and started:** SIGTERM at 23:24:06Z. 56,876 transactions were
  saved to `mempool.dat`; the worker exited with status 0 and the lock was
  released in 0.1 s. Archive loaded at tip 976,652; RPC answered by
  23:24:41Z. At 23:25:00Z: `[chainwork] spot check: 40 of 976653 record(s)
  agree with their headers`.
- **Mempool reload, the line this deploy fixes:** `49682 of 56876 in the
  pool ...; 7194 refused: 7194 missing-inputs, 0 conflicting, 0 policy, 0
  no-ack, 0 other (7194 re-offered, 0 then accepted)` at 23:25:59Z. The
  reasons now sum to the total. Blocks 976,653 (6,339 transactions) and
  976,654 (7,831) both arrived during the reload.
- **Verified live:**
  - New block 976,653 applied at 23:25:07Z and 976,654 at 23:25:36Z, each
    with the oracle's hash and chainwork
    (`00000000000000000000e9d32d6536df8e9052a8c08085c714c068458e9f5ac5`,
    `00000000000000000001ff15f370ddea4c1f7c63050e569919e2a3b7c031ae61`).
  - `NRestarts=0` and `active` at 10 minutes (23:34:32Z),
    `WatchdogTimestamp` advancing (23:32:12Z); no `[crash]` or `FATAL`
    line; 71 open descriptors in the main process; 10 peers; tip 976,654 =
    the oracle.
- **Note:** the boot line `checklevel=3 over 6 block(s) ...: 1 problem(s)`
  also appeared at the 2026-11-18 boot; it predates this deploy.
- **Rollback:** relink to `deploy-20261118b` and restart
  (`70-watchdog.conf` stays). No on-disk format changed.

## 2026-11-21 00:32Z — `deploy-20261121a`: no strike for a pass that failed in, or just after, a host-wide silence (PR #508)

- **What:** `main` at `0f954abc`. #508: a failing sync pass is not a
  strike while the last moment a failing pass found the whole host silent
  lies within its own window plus 25 s (`PASS_SILENCE_GRACE_MS`). It closes
  the 2026-09-27 item where passes that waited through a silence and failed
  just after it ended cost five legs their third strike. A lone leg still
  counts. Also on `main` since the last deploy: #506 (Windows port only,
  `asm/` unchanged) and #507 (a validation harness and docs).
- **Checked before the deploy:** the x86 gate passed with 0 failures and no
  warnings. `test_pass_silence_strike` passes 31 of 31; with the new rule
  disabled, its check "three passes failing just after the silence ended
  keep the leg" fails.
- Built from clean (`make -B daemon/bmcbitcoind` and the helpers by name) in
  a clean worktree at the merge commit, with no warnings. All five exec'd
  helpers were byte-identical; none was replaced. Wallet files were saved
  first. `MALLOC_ARENA_MAX=4` and `70-watchdog.conf` stay in place.
- **Before the restart:** `deploy-20261119a`, up since 2026-11-19 23:24Z
  (25 h), tip 976,807 = the Core v31.1 oracle; 163 open descriptors.
- **Stopped and started:** SIGTERM at 00:32:21Z. The worker exited with
  status 0 and the lock was released in 0.1 s. RPC answered by 00:33:02Z.
  At 00:33:23Z: `[chainwork] spot check: 40 of 976808 record(s) agree with
  their headers`. Mempool reload at 00:35:40Z: 61,504 of 61,504 admitted,
  0 refused.
- **Verified live:**
  - New block 976,808 applied by 00:39:33Z with the oracle's hash and
    chainwork
    (`00000000000000000001c148115a290a8e731ebb888a464bd9690ba56c126b05`).
  - `NRestarts=0` and `active` at 10 minutes (00:42:31Z),
    `WatchdogTimestamp` advancing (00:40:28Z); no `[crash]` or `FATAL`
    line; 63 open descriptors in the main process; 8 peers; tip 976,808 =
    the oracle.
- **Not yet seen on mainnet:** the new rule's log line (`... after the host
  was last seen silent ... not a strike`) needs a host-wide silence; none
  occurred in the first 10 minutes.
- **Note:** `systemctl` warned that the unit "changed on disk". No file of
  this unit changed after the running process started, and the loaded
  limits, watchdog and environment matched the files; the flag came from a
  system-wide reload on 2026-11-20. No `daemon-reload` was run.
- **Rollback:** relink to `deploy-20261119a` and restart
  (`70-watchdog.conf` stays). No on-disk format changed.

### 2026-11-27 — `deploy-20261127a` & `deploy-20261127b` (PR #511, 2026-11-27 Full Audit Remediation)

- **What landed:** Complete Wave 1 (`deploy-20261127a`, commit `654441f6`) and Wave 2 (`deploy-20261127b`, commit `025a5e16`, merged as PR #511 `b53221a9`) remediation of the 2026-11-27 full 8-track code audit: 15/15 CRITICAL, 21/21 HIGH groups, and 12 high-impact MEDIUM findings across x86-64 assembly, macOS ARM64 assembly, shared C daemon/RPC/wallet/mempool modules, and CUDA kernels. Full ledger in `docs/audits/REMEDIATION_REPORT_2026-11-27.md`.
- **Checked before both deploys:**
  - Static auditors (`abi-check`, `callee-saved-check`, `prereq-check` 629 rules, `runlist-check` 487 sources / 474 gated, `log-literal-check`): ALL PASS.
  - Full Linux x86-64 gate (`make -C asm test` + `make -C asm gate-log-check`): `GATE LOG AUDIT OK: make exited 0; all 483 gated tests ran; no failure markers.` (including ASan+UBSan `san-check`, `link-check`, `script-flags-check` vs Core v31.1, and all 16 checks in `test_audit_2026_11_27`).
  - Full native macOS Apple Silicon gate (`port/osx/run_tests.sh`): **455 PASS, 12 SKIP, 16 N/A, 0 FAIL** (483 commands).
- **Built & deployed:** `make -C asm runtime` (`-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Werror -Wl,-z,relro,-z,now`), installed atomically as `bmcbitcoind.deploy-20261127b` (32,617,072 bytes) behind `bmcbitcoind.live` symlink, restarted `bmcbitcoind.service`.
- **Verified live (`deploy-20261127b`):**
  - `systemctl is-active bmcbitcoind`: `active`.
  - `getnetworkinfo`: `bmc_build_commit: "025a5e16"`, `bmc_build_dirty: false`, `version: 310100`, `warnings: []`.
  - `getblockchaininfo`: mainnet synced at height `977,862 / 977,862` (`bestblockhash: 00000000000000000001d9f60444f4a3cb582df1c50b370e108dda268b3aa3cf`, `verificationprogress: 1`, `initialblockdownload: false`, `warnings: []`).
  - `getmempoolinfo`: `loaded: true`, `size: 12,905`, `fullrbf: true`, `optimal: true`.
  - `estimatesmartfee 6`: `{"feerate": 0.00002226, "blocks": 6}` (confirming live H-01 fee estimator wiring and MED-05 finite validation).
- **Rollback:** Prior binaries `bmcbitcoind.deploy-20261127a` and `bmcbitcoind.deploy-20261121a` kept intact beside `bmcbitcoind.live`; no on-disk format changed.
