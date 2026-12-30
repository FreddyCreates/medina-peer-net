# Active State: authenticated cold checkpoint archives

This owner-local, opt-in durability layer extends the existing compact
checkpoint review. It does not add a network endpoint, a daemon command,
external service, wallet/chain operation, key retrieval, or worker authority.
The existing ActiveState, compact checkpoint, gateway and Solana source are
unchanged. This module deals only with immutable historical checkpoint data.

## What the archive contains

A bounded selected range of at most 16 checkpoint versions, up to 24 MiB
canonical plaintext before the outer encryption and at most 4,096 referenced
compact chunk IDs. It contains the exact existing encrypted v1/v2 packets,
signed transition evidence, compact policy/scope and unique referenced
ciphertext chunks, including manifest and chunk nonce evidence. Compact
chunks are reused only within this archived owner-agent range. There is no
compression, cross-agent reuse, key export or arbitrary data/host export.

The full payload is additionally sealed by AES-256-GCM with a separate
HKDF-SHA256 archive domain, random 256-bit salt and random 96-bit nonce.
The owner already holds the existing checkpoint master; neither the master,
derived keys nor plaintext state is stored in or next to the archive by
this implementation. The outer AAD binds the precise format, agent, selected
version range, and snapshot version/root/receipt. Header identity/range/
opaque roots, file size and change patterns remain observable. Legacy
state digests and transition metadata are inside the outer encrypted
payload. No archive material goes on-chain.

Each export authenticates the source packets, exact evidence, signed
worker transition, current snapshot pin, and compact data before serializing.
Every archive is self-contained for its selected versions; restore does
not depend on an older archive or a recursive delta chain. A very large
history must be archived in multiple explicit bounded ranges. This is
**cold backup and missing-data repair**, not automatic live garbage
collection; it does not delete or reclaim existing database rows.

## Owner-local operations

The explicit owner/controller can export an existing verified range:

```python
from checkpoint_archive import export_archive, save_new_archive

# The existing controller supplies the trusted ActiveState object.
# Retain the verified snapshot and target receipt pins independently of file.
verified = active.verify(agent)
snapshot = {k: verified[k] for k in ("version", "root", "receipt")}
target_receipt = active.history(agent)[target_version]["receipt"]
blob = export_archive(active, agent, first_version, last_version, snapshot)
save_new_archive(owner_selected_new_path, blob)
```

The local POSIX file helper makes a private mode-0600 temporary file,
fsyncs its contents, atomically publishes the completed file without
overwriting any destination, and fsyncs the containing directory. It
refuses pre-existing destinations and symlinks; loading rejects symlinks,
special files, nonprivate files and oversized inputs. Keep the archive
in a separate owner-controlled backup location and retain the existing
master and independently trusted snapshot/target receipt pins separately.
No automatic cloud sync or recovery without the master is implied.

### Offline historical data recovery

Even if the local journal is lost, the owner may recover one original
historical state without creating any new active journal:

```python
from checkpoint_archive import load_archive, restore_archived_state

blob = load_archive(owner_selected_archive_path)
state = restore_archived_state(
    owner_master, blob, agent, independently_retained_snapshot,
    target_version, independently_retained_target_receipt,
)
```

The function authenticates the entire bounded archived range, exact
owner/agent/snapshot/target receipt, ordered packet and chunk evidence,
legacy AES-GCM payload or compact keyed manifest, and original worker
signatures. Only the selected state is returned after verification, not
leases, hosts, grants, tickets, cryptographic credentials, runtime
authority or a new executable journal. An archived range ending before
the pinned snapshot does not independently prove membership in the
unarchived suffix; the independently retained target receipt pins the
exact selected state. This is not a newer-head or light-client proof.

### Missing-data repair of an existing canonical journal

```python
from checkpoint_archive import repair_archive

result = repair_archive(active, agent, blob, independently_trusted_current_pin)
```

Repair requires the existing canonical evidence and an exact current
snapshot pin. It may repair archived ancestors after newer transitions
only when the archived snapshot anchor and each archived record still
match the existing canonical evidence exactly. It does not reconstruct
missing evidence or advance authority. An existing different packet or
chunk is a conflict, not permission to overwrite it; use independently
verified offline data for owner review instead of destructive replacement.

All missing packet, scoped chunk and manifest nonce insertions occur in
one existing FULL-synchronous SQLite transaction. Every restored state
is independently decrypted and checked against original signed evidence
before commit. Conflicts, malformed archives, duplicate/missing/unrelated
chunks, nonce conflicts, foreign scopes, old/new head mismatch and
missing evidence fail closed, rolling back every insertion. The exact
same completed repair is a no-op. The underlying canonical head,
lineage epoch/time floor, current and historical tickets, resource
delegation and gateway/Solana authority rows are not rewritten. No
public repair endpoint or authority reactivation is added. A full
canonical history check remains `active.verify(agent)` after repair.

## Measured local fixture results

```sh
PYTHONPATH=. python benchmarks/checkpoint_archive_benchmark.py
```

The exact prior compact review's ActiveState v1 and opt-in v2 lanes were
run through this same archiver. Generated high-entropy base64 JSON, 16
checkpoint versions, 262,158 canonical bytes per version, five samples
per operation. Actual private local encrypted file bytes after fsync;
no network transfer, production data or remote throughput.

| Workload | Whole-packet archive | Compact archive | File reduction | Unique compact chunks |
|---|---:|---:|---:|---:|
| Sparse fixed-location edits | 11,216,894 bytes | 792,762 bytes | 92.93% | 80 |
| Full high-entropy replacement | 11,216,894 bytes | 7,881,282 bytes | 29.74% | 1,040 |

For replacement there is no sparse reuse; remaining savings are mostly
binary/base64 encoding versus the old hexadecimal whole-packet format.
The archive is encrypted again, not a claim that encrypted ciphertext
is compressible. Local latency in this single run (milliseconds):

| Workload | Whole export p50/p95 | Compact export p50/p95 | Whole offline read p50/p95 | Compact offline read p50/p95 | Whole repair p50/p95 | Compact repair p50/p95 |
|---|---:|---:|---:|---:|---:|---:|
| Sparse | 225.603 / 279.294 | 148.214 / 216.707 | 285.688 / 648.323 | 111.895 / 120.944 | 280.034 / 336.479 | 128.088 / 356.077 |
| Replacement | 242.269 / 417.188 | 294.788 / 475.319 | 252.566 / 399.135 | 360.452 / 567.364 | 267.851 / 281.425 | 297.574 / 327.902 |

Offline read authenticates every archived record, not only the selected
version. The repair workload deletes one packet in the synthetic whole
lane and one packet, one chunk and one nonce registry row in the
synthetic compact lane before timed repair. Production archive code
never deletes rows. Export, read and repair times include full
authentication and may be slower for replacement-heavy states; no
universal acceleration, power-loss simulation or latency SLA.

## Regression evidence and trust limits

Focused tests exercise exact mixed legacy/compact history, owner offline
recovery, foreign/wrong-key/tampered/malformed archive refusal, independent
pin mismatch, legacy archive compatibility after opt-in, stale/missing
evidence, nonce conflict, private atomic file and bounds. Actual separate
controller processes compete on the same missing-data repair; only one
inserts, the other returns an exact no-op. A process is killed before
commit and after commit before acknowledgment; failed writes roll back
and exact retry recovers. Resource authority rows remain unchanged.

This is owner-controlled data durability, not authenticated distributed
storage, recovery of a lost master, physical-host failover, whole-DB
rollback detection, or the resurrection of an old host/lease. It relies
on the prior trusted controller, key custody and independently retained
canonical pins. No direct privileged SQL attacker or full-machine
rollback guarantee is claimed.
