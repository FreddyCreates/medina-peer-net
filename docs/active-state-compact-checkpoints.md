# Active State: scoped, incremental encrypted checkpoint storage

This is an opt-in storage and transfer format inside the existing Active State
controller, not a new blockchain, compute execution API or key-sharing service.
The legacy MPN/ACTIVE-STATE/1 whole-state packet, reader, signatures, roots,
historical ciphertext and existing local-only workflows are preserved.

## Activate once per owner-agent, not globally

The controller creates a new agent with
`ActiveState.create(agent, state, compact_enabled=True)`, or calls
`enable_compact(agent)` on an existing agent after verifying its local history.
Activation is immutable and starts at the next version for an existing agent.
The returned random scope is unique to that owner-agent journal. Existing
versions keep their exact whole-packet encrypted bytes and roots. The old
binary may still operate on legacy agents but database triggers refuse its
attempt to append a whole packet under the compact policy. An opted-in head
may advance only one version and cannot be replaced at the same version. Old binaries must
be stopped before activation; an old controller with local disk access can
still inspect encrypted metadata, and direct privileged SQL access, replacing
the database/filesystem and restoring an entire old snapshot are outside the
fence. A compact reader fails closed when policy and packet domain disagree.

## Encoding and cryptography

- Canonical JSON state bytes, maximum 1 MiB, split into fixed 4 KiB chunks
  (at most 256 per version). No compression is used. Insertion shifting
  therefore destroys most reuse; no content-defined chunking claim.
- A 256-bit random scope and agent identity domain-separate HKDF-SHA256
  derivation from the controller's existing 256-bit master. Separate keys
  serve chunk HMAC identifiers, chunk AES-256-GCM, manifest AES-256-GCM, and
  whole-state HMAC authentication. The same plaintext in different owner-agent
  scopes has unrelated chunk IDs; no global/cross-agent deduplication.
- Chunk ciphertext is authenticated with its scope, agent, keyed identifier and
  exact byte length. New ciphertext uses randomly generated 96-bit AES-GCM
  nonces, checked for uniqueness per scope and key domain inside the same
  SQLite write transaction. Existing authentic unchanged ciphertext can be
  reused, not re-encrypted with its nonce. Manifest nonces have a separate
  durable uniqueness registry. Hashing is not encryption.
- The encrypted manifest authenticates every ordered chunk identifier and
  length, total state bytes and whole-state keyed MAC. Its associated data
  binds version, parent encrypted root, owner-agent scope and format. The
  outer root is the canonical encrypted packet digest, not a plaintext state
  digest. Compact transition evidence also stores a scope-keyed state digest
  with an explicit mode; it retains the existing worker signature/request
  verification over the original task and state, but does not persist the
  raw unkeyed state digest for newly compact versions. Legacy records are
  unchanged. The chain continues to see only the existing opaque encrypted
  checkpoint/receipt commitments, never chunk IDs or plaintext state.
- Each manifest is a complete ordered index into immutable encrypted chunks;
  random-access restore is bounded by one manifest and the current state's
  chunk count, not a recursive delta chain. History verification still checks
  all versions and signatures, and storage retains historical chunks. No
  garbage collection is implemented; quotas/retention and secure backup
  policy remain release considerations.

Equality within one opted-in scope is intentionally observable through
chunk identifiers/reuse, versions, nonces, ciphertext lengths and transfer
sizes. Scope IDs and metadata are not secret. Legacy local evidence includes
the earlier unkeyed state digest; the format does not retroactively conceal
it. The existing evidence reason/telemetry strings remain controller-local
metadata, not encrypted state; do not include secrets there. No compression
of secrets with attacker-controlled material, no claim of traffic-analysis
resistance or independently audited cryptographic security. Master keys
remain with the controller; this is not hardware-backed key custody.

## Authorized transfer and restore

For compact checkpoints, the controller-mediated `checkpoint(ticket)`
refuses the old transfer API rather than returning an incomplete packet.
Use `checkpoint_bundle(ticket, known, signature)`, where the current worker
signs `compact_checkpoint.transfer_message(ticket, known)` with its existing
Ed25519 host key. The bounded sorted unique cache inventory is scoped to the
current exact ticket. The controller checks current lease, epoch, deadline,
ticket, checkpoint root and explicit compact ticket revocations both before
and after producing the encrypted bundle. The worker receives only the full
encrypted manifest and missing ciphertext chunks for that snapshot, not an
arbitrary chunk enumeration API. A cache miss fails closed and can be retried
with a reduced inventory while the exact ticket is still authorized.

`compact_checkpoint.restore_bundle` runs under owner/controller key custody
and verifies the expected root/agent/scope/version/parent, manifest order,
every chunk's AEAD and keyed ID, state MAC and canonical JSON before applying
any cache updates. Basic ciphertext caches are scoped by (scope, ID);
callers bound/evict them locally. No master-key transfer/distribution service
was added. A newly authorized independent recipient must receive its own
controller-mediated current transfer ticket; a previous epoch cannot use it.
The optional current ticket revocation is local controller authority; existing
gateway/Solana lease checks are unchanged.

`restore_at(agent, version)` is a local owner-controlled historical reader
for both formats, validating the exact record, parent metadata, packet and
worker signature; `verify(agent)` checks the complete canonical history.
The existing transition ticket signature and idempotency contract stays
intact. Used compact tickets may replay exact receipt metadata only during
the original current lease and deadline; old epoch or revoked tickets are
denied. Chunks, manifest, evidence, ticket receipt and lineage update are
one FULL-synchronous SQLite transaction. The benchmark and tests do not
claim replication across physical hosts or atomicity of local and on-chain
transactions.

## Measured local fixture comparison

Run from the source checkout:

```sh
PYTHONPATH=. python benchmarks/compact_checkpoint_benchmark.py --legacy-checkout /path/to/ac7f5ae-checkout
```

On 2026-12-29 the exact previous source file was verified as Git blob
`c0d8dc06c091645ce01deeff7b6c5f77d3ef0c35`. The baseline ran that prior
ActiveState implementation and exact v1 packet/read functions. The old
runtime lacked random-access historical API; the benchmark applies equivalent
local record/parent/signature checks around its old reader. Same generated
high-entropy base64 JSON fixture for both lanes: 16 checkpoints per workload
of 524,299 canonical bytes each. No private data. The transfer measurements are
actual canonical serialized request/response lengths in memory, not network
traffic. SQLite file bytes are measured after WAL truncation. Checkpoint
payload bytes include packet/root and chunk ciphertext/ID/scope/nonce/length
and manifest nonce registry (SQLite file bytes separately include metadata,
indexes and records).

| Workload | Whole v1 payload | Compact payload | Whole v1 DB | Compact DB | Serialized response reduction | Total serialized request+response reduction |
|---|---:|---:|---:|---:|---:|---:|
| Sparse fixed-position edits | 16,782,152 | 863,075 | 16,879,616 | 1,089,536 | 93.71% | 92.89% |
| Full high-entropy replacement | 16,782,152 | 9,004,040 | 16,879,616 | 10,399,744 | 29.87% | 29.07% |
| Insertion shifts | 16,782,152 | 9,004,040 | 16,879,616 | 10,395,648 | 29.87% | 29.07% |

Sparse response bytes total 16,781,128 → 1,054,878; warm median per snapshot
1,048,824 → 21,290 bytes, one changed chunk. Cold compact response 735,522
bytes. Full replacement and insertion shifts transferred 129 chunks per
warm snapshot; their remaining savings arise mainly from binary/base64
encoding instead of old hexadecimal encoding, not chunk reuse. Retained
chunk count was 144 for sparse edits vs 2,064 for both full-replacement
and shifting workloads.

| Workload | Whole write p50/p95 ms | Compact write p50/p95 ms | Whole restore p50/p95 ms | Compact restore p50/p95 ms |
|---|---:|---:|---:|---:|
| Sparse | 20.383 / 41.759 | 19.378 / 22.056 | 11.662 / 19.892 | 15.235 / 20.536 |
| Replacement | 16.976 / 42.013 | 15.231 / 27.863 | 11.880 / 16.417 | 15.840 / 28.707 |
| Shift | 20.211 / 61.038 | 14.179 / 19.425 | 12.343 / 17.718 | 15.844 / 21.807 |

Single local run, modest sample size, not a latency SLA. Compact decode and
restore can be slower because every chunk is independently authenticated;
the exact local fixture shows the clear value for sparse bandwidth/storage,
not universal compute acceleration.

## Verification

The focused tests exercise 40 successive sparse versions (over 200 actual
assertions), cross-agent isolation including keyed evidence, authenticated order
and length, missing/tampered chunks and payloads, nonce uniqueness and identifier collision
failure, bounded inventory/parser, monotonic rollback rejection, foreign/stale/revoked authority, exact previous
binary denial before and after compact activation, historical legacy restore,
actual interrupted write processes before and after commit, exact receipt
retry, independently signed worker handoff and competing transactional
controllers. Existing actual local Solana SBF gateway test opts in at version
2, commits the encrypted compact root using the unchanged program, and
exercises the next host's compact transfer within the existing chain-gated
receipt recovery lifecycle. No live chain, provisioned host or production
deployment certification.

```sh
MPN_COMPACT_PREV_SOURCE=/path/to/ac7f5ae-checkout \
PYTHONPATH=. python -m unittest discover -s tests -p test_compact_checkpoint.py -v
```
