# Active State continuity reference kernel

Source boundary: additive local module; existing PeerNet inference, consensus, host gateway,
wallet/signing and network behavior are unchanged. This implements a bounded slice of the
publicly documented [PROT-153 Active State/Memory Runtime](https://github.com/ItsNotAILABS/LOOM-Memoria-De-Intelligencia-/blob/8b406b062f182b6e9aaa207170dc188bc550e03f/research/DISSERTATIO_XXXI_MEMORIA_ACTIVA.md)
and [PROT-154 Foundation Floor delegation](https://github.com/ItsNotAILABS/LOOM-Memoria-De-Intelligencia-/blob/8b406b062f182b6e9aaa207170dc188bc550e03f/research/DISSERTATIO_XXXII_FUNDAMENTUM.md).
The following implementation is a local reference, not a deployed trustless network.

## Operational invariant

One trusted NOVA-shaped controller owns the SQLite transaction boundary:

1. Create a logical agent with an authenticated encrypted genesis checkpoint.
2. Explicitly issue a lease bound to a worker's Ed25519 public key; each authorized
   handoff increments the epoch using compare-and-swap.
3. Delegate a ticket that pins the current lineage root, receipt, agent, worker,
   epoch, deadline, result size/tick ceilings and recovery plan.
4. Transfer the content-addressed ciphertext and the agent-scoped key over a
   separately authorized/private channel. A worker verifies the digest and AES-GCM
   authenticated data and restores the checkpoint before performing a local task.
5. Verify the worker's signed transition; atomically append a new encrypted
   checkpoint, receipt and head in SQLite. The old receipt remains readable.
6. Exactly repeated signed submissions return the historical receipt without applying
   another transition. A competing ticket based on the old head, stale epoch,
   expired deadline, modified ticket, signature mismatch or ceiling violation fails.

The scope is pure state mutation; this kernel does not authorize external side effects.
Recovery plan names specify the policy a controller may use; no automatic retry of a
real-world action is implemented. No process can invoke a network destination through
this module.

State encryption uses a 256-bit controller-held master with HKDF-SHA256 agent-specific
key derivation and randomized AES-256-GCM checkpoint nonces. AAD binds domain, stable agent
ID, version and parent checkpoint. The content ID hashes the entire sealed packet,
not plaintext alone; fresh ciphertext intentionally prevents deterministic deduplication.
The signed worker request and evidence digest is verified during historical replay.
Only authenticated state contents are encrypted; public keys, timing, IDs, evidence
strings, receipt chain and state commitments are plaintext metadata. A low-entropy
state digest can be guessed; do not treat this as hiding all information. Never put
secrets in reason, counterfactual, recovery or telemetry strings. Agent key release is
a trust decision: a former authorized holder cannot be made to unlearn existing
plaintext or keys. Production key epochs, rotation, custody, retention and recipient
authentication require separate integration.

## Run

From the repository root:

    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_active_state.py -v

The test launches two separate subprocess workers with independent transient Ed25519
key pairs. Controller transmits the test-scoped state key through private stdin,
then verifies worker output. It exercises a new lease, controller close/open,
old committed-response replay, old pending ticket denial, tampered ciphertext,
wrong agent key, foreign host, malformed signature, deadline/observed rollback,
byte ceiling, concurrent SQLite transactions and historical tampering.

## Boundaries and next gate

- The controller API is local trusted operator code. It is not a remote authenticated
  service. Do not expose it directly or share the master key. Process isolation is
  not a security sandbox. Worker signature proves attribution to that key, not
  correct computation, physical host identity, hardware attestation, or independent
  verification. Workers can misreport tick use; the ceiling constrains admitted
  result metadata, not actual CPU/instruction/OS limits.
- Lease epoch is durable; elapsed time uses an observed wall-clock high-water mark,
  not a trusted time service. No availability/authority guarantee during partition.
  A restored database backup can roll back epochs; production needs anti-rollback
  anchoring/quorum and controlled recovery. Hash-linked local history detects
  mismatched data; a malicious trusted authority with keys could rewrite it.
- Checkpoint transfer here is whole-state, not incremental chunk sync; no throughput,
  independent-host, mobile lifecycle, TEE or cryptographic computation claim.
- Connect only via a separately verified scoped gateway and native PeerNet
  artifact integrity/validator finality where appropriate. For irreversible
  operations, require a distinct authorized effect gateway with persistent
  idempotency, fencing and external receipt reconciliation. An unknown external
  effect cannot safely be recovered by re-running this state transition.
