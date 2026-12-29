# PeerNet Solana Agent Authority / Checkpoint Program (V1)

This independent native Solana program gives a PeerNet agent a stable,
owner-scoped program-derived state account and on-chain authority/lineage
rules. It does **not** execute inference, Linux, Python, a browser, external
HTTP, or arbitrary remote side effects. No trade, token, spend allowance,
withdrawal, fee market, or custody operation exists here. Initialization
requires the owner's normal rent funding for the PDA; there is no later
lamport withdrawal or close/reinitialize instruction.

The existing VQCHAIN native execution, signed agent checkpoints, supervisor,
capability gateway and Active State store remain independent. This program
does not yet gate those services. It is a new on-chain primitive with a
pinned SDK, not a deployed network or proof of arbitrary computation.

## Account and authority

Canonical PDA: `find_program_address([b"mpn-agent-v1", owner_pubkey,
agent_id_32], program_id)`. The program checks canonical bump, PDA, exact
program ownership, account writability and signer at every mutation. The
owner is immutable. Published deployments must pin the actual program ID
and cluster separately; no default or production ID is supplied.

The optional offline SDK computes a versioned stable agent ID by hashing a
separation domain, 32-byte persisted Active State namespace, exact VQCHAIN
genesis and deployment-event hashes, and a one-byte length-prefixed
canonical agent ID. It does not export the raw namespace on-chain. Another
identity mapping must use a distinct version/domain and preserve the
owner-authorized mapping out of band. An agent ID can also be supplied by
an owner as an opaque nonzero 32-byte value.

| Opcode | Exact bytes (little-endian u64) | Accounts, in order |
|---|---|---|
| 0 Initialize | 0 + agent ID[32] + initial checkpoint root[32] = 65 | Owner signer/writable (payer); canonical PDA writable; System Program readonly |
| 1 Delegate | 1 + expected epoch[8] + delegate pubkey[32] + exclusive expiry slot[8] = 49 | Owner signer; PDA writable |
| 2 Revoke | 2 + expected epoch[8] = 9 | Owner signer; PDA writable |
| 3 Checkpoint | 3 + exact epoch[8] + next sequence[8] + previous root[32] + new checkpoint root[32] + receipt root[32] = 113 | Current delegate signer; PDA writable |

No extra instruction bytes or extra accounts are accepted.
Owner grants and revocations atomically increment a checked u64 epoch.
A grant requires a distinct nonzero delegate and expiry strictly after the
runtime Clock slot, at most 7,200 slots ahead. At or beyond expiry the
worker is denied; renewal or worker rotation creates a new epoch, even
when retaining the same worker key. Revocation is checked against the
expected epoch and clears the delegate and expiry. A worker cannot
delegate, revoke or change owner. A state account retains its checkpoint
sequence even when the lease changes.

Checkpoint authorization requires the active delegate's signature, exact
epoch, next global sequence, exact previous checkpoint, nonzero distinct
new root, nonzero receipt root, and a non-regressing runtime commit slot.
The write is atomic: stale/replayed, out-of-order, wrong-parent or expired
writes fail without changing account state. It is allowed to anchor a
later logical state with a historically repeated root, but not the exact
same parent root for a new transition; the sequence and parent bind the
transition. The program stores only current and previous roots, not a
complete history. Historical receipts need separate retained records or
independent chain history retrieval.

A pre-funded system-owned PDA is initialized with rent top-up if needed,
then program-signed allocation and assignment. No existing program-owned
or allocated account can be initialized again.

## Binary account layout

240 bytes exactly; all integers u64 little-endian except one-byte version
and bump. Reserved bytes must remain zero.

| Offset | Size | Value |
|---:|---:|---|
| 0 | 8 | ASCII MPNAGT01 |
| 8 | 1 | Version = 1 |
| 9 | 1 | Canonical PDA bump |
| 10 | 6 | Reserved zero |
| 16 | 32 | Owner pubkey |
| 48 | 32 | Stable agent ID |
| 80 | 32 | Delegate pubkey, zero when unleased |
| 112 | 8 | Lease epoch |
| 120 | 8 | Exclusive expiry slot, zero when unleased |
| 128 | 8 | Global checkpoint sequence |
| 136 | 8 | Initial/last commit slot |
| 144 | 32 | Previous checkpoint root, zero until first commit |
| 176 | 32 | Current checkpoint root |
| 208 | 32 | Receipt root, zero until first commit |

## Active State and gateway boundary

An Active State checkpoint root is the digest of the canonical encrypted
checkpoint packet; its receipt root is the digest of canonical transition
evidence. Both are opaque inputs here. Anchor exactly the independently
verified pipeline outputs and retain encrypted artifacts separately. A
hash/commitment proves neither data availability nor correct inference nor
an authentic Internet response without verification. The current
authorized delegate can publish an arbitrary nonzero root; prevent that by
isolating its signing capability and independently authenticating the
off-chain evidence before authorization. Future proof verification must
bind program ID/cluster/account namespace, epoch, sequence, previous/new
roots, and receipt root; do not infer it from this contract.

Active State versions and leases use their local persisted namespace and
wallclock epochs, while this program uses monotonic Solana epochs and
runtime slots. Never equate a slot with a fixed UTC duration or pretend the
two systems update atomically. For integration, define an explicitly
authorized mapping between the local version/epoch and the chain
sequence/epoch; require exact finalized account owner+PDA+identity+
previous/new root and receipt comparison before treating a chain anchor
as accepted. Keep provider-side idempotency, local transactional fencing,
reconciliation and durable evidence separate. A revoked chain lease
cannot cancel an already-submitted external provider operation or
automatically revoke unrelated API credentials.

The independent signed capability gateway currently uses local authority
and an exact committed PeerNet deployment event. This module does not
change its permissions, issue new gateway grants, or claim an on-chain
settlement policy. Do not put wallet keys, prompts, models, access tokens
or encrypted checkpoint contents into public transaction data.

## Reproducible verification

Pinned Rust and Solana SDK: Agave 2.1.21 (same Solana 2.1 family used by
serviceonsolana), native Rust 1.89.0 for host tests, Rust 1.79 compatible
dependency resolution and locked Cargo graph, platform-tools v1.43 for
SBF. The separate offline JavaScript ABI pins @solana/web3.js 1.98.4;
numbers are exact BigInt and addresses are checked with the actual SDK.

```sh
cargo test --locked --lib
npm ci --ignore-scripts
npm test
cargo build-sbf -- --locked
SOLANA_TEST_VALIDATOR=/path/to/solana-test-validator \
  SOLANA_SBF_BINARY=target/deploy/medina_peer_net_solana.so \
  npm run test:validator
```

The validator fixture only creates an isolated loopback ledger, loads
the SBF binary from disk into genesis without upgrade authority, and
uses random ephemeral test keys and fixture lamports. All of its RPC
requests target its own localhost server. It does not contact a public
network, submit a real transaction, use a real wallet, or deploy externally.
No deployment command is provided. Independent program audit, actual
compiled SBF verification, finalized Devnet certification and integration
with the gateway are release gates; report the observed gates separately.

References: [Solana program execution](https://solana.com/developers/docs/core/programs/program-execution),
[PDAs](https://solana.com/developers/docs/core/pda), [Solana CPI](https://solana.com/developers/docs/core/cpi),
[Clock](https://docs.rs/solana-program/2.1.21/solana_program/clock/struct.Clock.html),
[serviceonsolana native program precedent](https://github.com/FreddyCreates/serviceonsolana/tree/main/programs/service_stake).

### Local certification evidence (2026-12-29)

- Native Rust host tests: 7 passed with the committed Cargo lock.
- Offline exact SDK ABI/PDA tests: 3 passed with the committed npm lock.
- Official Agave 2.1.21 SBF build (platform-tools v1.43) completed
  with exit 0. Stripped ELF size 92,152 bytes; SHA-256
  `30bf3eca6c829f96e399316d8e7796dd62664fa20264103141af2bca59131c89`.
- Fresh loopback Agave 2.1.21 validator, compiled SBF loaded at genesis:
  initialization, wrong owner/delegate, incorrect sequence/parent,
  exact checkpoint and receipt, replay, revocation, rotation, exclusive
  slot expiry, and pre-funded PDA all exercised. Failed mutations left the
  account exactly unchanged. The final test used HTTP confirmation and
  completed all assertions in approximately 16.9 seconds.
- Actual local transaction receipt compute units (including the fixture's
  compute-budget instruction): initial creation 6,664; pre-funded creation
  10,345; grants 3,283–3,311; checkpoint writes 3,351–3,355; revocation
  2,963. These are isolated local validator measurements, not mainnet
  fee, latency, throughput, or proof-system benchmarks.

No public chain RPC, funded wallet, external deployment, or token movement
occurred. The remaining release gates are independent program audit,
explicitly approved Devnet certification and a verified gateway/Active State
adapter. The binary, generated build keypair, test ledgers, dependency trees,
toolchain and ephemeral test keys are not included in the source branch.
