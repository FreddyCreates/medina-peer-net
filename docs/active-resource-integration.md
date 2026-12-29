# Active State + PeerNet resource integration

**PARTIAL: verified single-host, off-chain service.** This review combines the native PeerNet agent lifecycle, existing encrypted Active State continuation kernel, and the scoped resource gateway. Their original computation/consensus code is not replaced. The two reviewed resource/continuity increments are integrated at one durable resource-admission boundary.

## Authority and state machine

The logical agent is a VQCHAIN/3 agent with a verified current deployment event. The owner-signed **MEDINA/2 active compute grant** explicitly names the persistent Active State namespace and authorizes the continuation policy `current-host-receipt-only`. It binds the original execution delegate, exact route and tenant, original agent deployment, resource quota, and expiry. A Coffer-compatible Solana Ed25519 UTF-8 message signature remains an off-chain signature, not proof of funds or on-chain execution.

A controller-local Active State owner gives the current host an exact resource ticket: namespace, agent, host public key, host epoch, checkpoint root/version/receipt, grant ID, route digest, logical operation ID, mode (execute or receipt), byte ceiling, and deadline. The controller may revoke that ticket. A worker signs an invocation over the entire ticket hash, host/epoch, grant, mode and logical ID. The original owner-authorized execution delegate alone can initiate egress. A different current host after an operator-approved handoff may obtain a **receipt-only** ticket under the original grant and read the exact terminal receipt or the uncertain status, while the owner grant is still valid. It cannot execute using the old host's grant.

Gateway and Active State share **one private SQLite database**. Both use an immediate transaction for lease updates or admission. At admission the gateway verifies current quorum state, current host, scope, lease/expiry, checkpoint lineage and budget, then atomically commits both a resource-namespace reservation and the gateway journal reservation. Global operation IDs are scoped to the logical agent, not just the grant: a new host or grant cannot initiate an already-admitted operation. Any unresolved external operation holds all new egress for that logical agent, including new grants. There is no automatic retry or operator override for unknown external outcomes in this increment.

The side effect happens outside the DB transaction. Admission and lease change serialize, and the gateway checks authority again immediately before the call, but **a handoff may occur between that check and dispatch**. An already-admitted bounded read may therefore finish during handoff. The previous host cannot obtain bytes after observed stale/revoked/expired authority, and the terminal effect receipt records the original host, epoch, ticket and checkpoint lineage. Terminal commit updates both reservation stores in the same DB transaction. Current host receipt recovery uses a fresh receipt-only ticket; the canonical receipt/body remain byte-identical. If the gateway process died after upstream admission but before receipt commit, status stays uncertain and all new egress for that logical agent is held. This is a conservative admission fence, not universal exactly-once external execution. A process may die after sending, and no network protocol can infer an unknown upstream effect from a local lock.

No on-chain state verification, remote lease arbitration, storage backup anti-rollback, device-wide sandbox or public Internet certification is claimed. Both journals rely on the same trusted private local host and database; creating an alternate uncoordinated journal cannot be protected by SQLite. Receipt hashes do not attest upstream truth. The gateway has no Active State encryption master key and cannot decrypt checkpoints; returned resource bytes are retained as permission-protected local SQLite data, not encrypted NovaVault storage.

## Operator setup and invocation

Initialize Active State with private file permissions and the intended controller key. Then provision the namespace exactly once in the **same database**:

```python
from active_state import ActiveState
from active_resource import initialize_namespace, delegate, revoke
from compute_gateway import active_grant_message, active_invocation, coffer_message, coffer_signed
from chain import hash_obj
# Local operator only: use a private file created with umask 077.
# active = ActiveState(private_db_path, existing_controller_key)
# namespace = initialize_namespace(active)
# active.create(...) / active.handoff(...) as in active-state-continuity.md.
# grant = active_grant_message(namespace, genesis, agent, tenant, deployment_digest,
#                              original_delegate_base58, approved_route, unique_nonce,
#                              issued_unix_seconds, expires_unix_seconds, max_calls, max_bytes)
# Owner obtains completed policy-approved Coffer or local Ed25519 signature.
# signed_grant = coffer_signed("grant", grant, verified_response, owner_address)
# ticket = delegate(active, agent, current_host_hex, epoch, hash_obj(grant),
#                   hash_obj(approved_route), durable_operation_id, "execute", byte_ceiling, duration_ms)
# request = active_invocation(hash_obj(grant), "execute", durable_operation_id, ticket)
# Host signs exact canonical request. Send {"grant":signed_grant,"ticket":ticket,"request":signed_request}.
```

For current-host takeover, owner/controller hands off the existing logical agent using exact expected epoch, then issues `delegate(..., "receipt", ...)` for the **same original grant and operation ID** and current host/epoch. The original owner grant and explicit recovery policy remain required. Do not generate a new ID to bypass ambiguity. Use `revoke(active,ticket)` to revoke a resource ticket; original grant-wide revoke remains available. The controller and gateway must use the same OS clock and private SQLite journal.

Start gateway only on 127.0.0.1:

```sh
python compute_gateway.py /private/genesis.json /private/blocks /private/joint.sqlite /private/routes.json --active-namespace EXACT_NAMESPACE
```

The CLI requires explicit integrated namespace; legacy compatibility review CLI only accepts local governed observer fixture routes when explicitly started with `--standalone-review`. The original MEDINA/1 programmatic review API remains for its regression tests and is not an alternative production authority. A namespace-bearing DB rejects an omitted or wrong namespace. No public serving port, arbitrary command, wallet mutation, deployment, or new provider permission is added.

## Verification

```sh
make avx2
MPN_TEST_VLAPTOP_CHECKOUT=/private/vlaptop PYTHONPATH=. python -m unittest discover -s tests -v
```

Combined tests actually run two separate worker processes over the gateway's local HTTP API. First host's worker is killed after the controlled upstream receives an admitted request; controller hands off to second host, stale host/foreign signature and old-grant execute are refused, and second host with a scoped receipt-only ticket gets exact committed receipt/body after upstream completes. The original epoch remains in the receipt. An additional scenario actually SIGKILLs the gateway after upstream admission, starts a fresh gateway process on the same shared journal, obtains uncertain from the new host and refuses a fresh grant/new ID. Exactly one upstream request was observed in each fixture case. These fixtures do not involve a public Internet provider, real Coffer wallet, Solana transaction, remote Capsula fleet, or financial action. Existing actual governed vLaptop process, TLS controlled transport, native AVX2 and Active State cryptographic continuity checks remain in the same regression suite.
