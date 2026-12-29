# Finalized Solana authority admission for the PeerNet gateway

This source lane uses the actual Solana agent authority program in
[`solana/`](../solana/) and the existing transactional Active State
capability gateway. It is an opt-in, chain-bound gateway mode. It adds no
transaction, wallet signing, token transfer, shell, or financial execution
API. The gateway itself only makes read-only JSON-RPC observations.

## Configure an exact trusted observer

Install the existing project dependencies and the optional pinned
`solana/requirements-gateway.txt`. An existing Active State journal must
have its persisted namespace, exact VQCHAIN/3 genesis, signed agent
deployment, local host lease, and resource delegation. Operator
configuration is local, not a request-supplied arbitrary URL.

Provide a JSON configuration file with all of these fields:

| Field | Meaning |
|---|---|
| `rpc_url` | Explicit `http://127.0.0.1:PORT` or credential-free HTTPS hostname/path; no redirects, embedded credentials, queries, or fragments |
| `genesis_hash` | Exact Solana network genesis hash (canonical 32-byte base58) |
| `program` | Exact canonical 32-byte program address |
| `program_sha256` | SHA-256 of the exact immutable executable ELF bytes |
| `owner` | Solana public key corresponding to the existing VQCHAIN/3 genesis Ed25519 authority |
| `max_age_seconds` | Maximum finalized block-time age, 5–120 seconds |
| `max_lag_slots` | Maximum catch-up lag, 0–32 slots; no stale-context admission |

Launch the original controller-owned loopback gateway using
`--active-namespace <existing namespace> --solana-authority-config <config.json>`.
The existing route configuration/observer tokens are unchanged. The
public key, network identity, program hash, and endpoint configuration
are not wallet secrets; do not put private keys or API credentials in
the config. An HTTPS call pins a public IP to the configured hostname
using normal TLS hostname verification; a loopback observer must be
under the operator's exclusive trusted control. The RPC is not a
trustless Solana light client.

The chain-bound journal now stores a versioned authority mode
`chain-bound-v3`. It refuses MEDINA/1 and MEDINA/2, plus the exact earlier
chain-aware binaries which know only the unversioned or v2 mode. Configuration
fingerprint changes remain denied. A promotion refuses unresolved old
local-only operations. Existing committed legacy payload bytes and original
receipts move into a private archival table, are verified against the
receipt body hash, and are withheld from the old gateway read path.
Persistent SQLite triggers refuse old MEDINA/1–2 grant/operation writes
after promotion. Committed MEDINA/3 receipts remain recoverable with valid
current authority. Stop all old processes before promotion: an already
admitted old operation or in-memory response cannot be fenced by a newer
local database trigger. This is not protection against a privileged database
operator or restoring a pre-migration DB snapshot. No public archive-reading
endpoint is added. MEDINA/1 and MEDINA/2 remain
explicitly local-only on journals that have not opted into chain
authority; no legacy local grant is accepted by the chain-bound mode.
A health response reports its configured admission mode, not RPC
availability or permission to perform an operation.

## Signed authority and exact identity

A `MEDINA/3:solana-active-compute-grant` includes the original signed
VQCHAIN/3 grant fields, Active State namespace, recovery policy
`same-solana-lease-receipt-only`, and a signed `solana` object containing:
`genesis_hash`, `program`, `program_sha256`, `owner`, `agent_id`,
`pda`, `chain_epoch`, and `local_epoch`. Use
`compute_gateway.solana_grant_message` to construct the canonical
owner-signed grant. The existing invocation includes the signed grant
digest and exact ticket digest, current host and local epoch, so no
independent unbound authority can be attached to the request.

The namespace/genesis/deployment/agent digest mapping exactly matches
the offline JavaScript `stableAgentId` in `solana/abi.mjs`. The optional
Solders SDK derives the canonical Solana owner-scoped PDA. The program
owner and PDA bump/agent ID are checked, not inferred from a file name.
The signed chain epoch is not the local wallclock epoch. The exact
separate mapping is checked against the live Solana account and the
existing Active State ticket. The worker's raw Ed25519 key must be the
current local lease host, the Solana delegate and the owner-signed
grant's delegate; the chain lease must be unexpired in finalized slots.
A new worker requires a new owner-signed grant scoped to both new lease
epochs.

The program stores a global checkpoint sequence. This adapter requires
it to equal the Active State checkpoint version. The current chain
root must equal the ticket's actual local encrypted checkpoint root and
the receipt/previous root must match the local signed transition
evidence. The local evidence record and encrypted packet digest are
recomputed under the local admission lock. Sequence 0 deliberately
uses zero prior/receipt roots on-chain and an independently stored local
genesis receipt; after the first transition the on-chain receipt root
must equal the exact local receipt. During the local→chain checkpoint
gap no new work is admitted. The program cannot by itself attest the
correctness of arbitrary worker-submitted roots.

## RPC evidence, fences, and race boundaries

Before each admission attempt and before an already reserved dispatch
or receipt disclosure:

1. Verify the configured network genesis hash and fresh finalized slot
   time. Persist the observed finalized-slot high-water even if a later
   account read fails.
2. Fetch the program, canonical ProgramData (if applicable) and exact
   agent PDA in one finalized-context `getMultipleAccounts` request with
   `minContextSlot`. Reject missing, malformed, stale, wrong-owner and
   wrong-network responses. Verify the executable byte hash. Accept
   immutable Loader v2 direct ELF, or Loader v3's canonical Program and
   ProgramData accounts only when the actual upgrade authority Option
   is **None**, not a zero-valued Some key. A mutable program is denied.
3. Independently check the latest finalized slot, block time and
   genesis again, and durably advance that credible slot floor before
   interpreting the account response (even if it is later rejected).
   If account context lags a known finalized slot, repeat the read at the
   newer minimum context within the bounded attempt/time/lag budget.
   Admission requires exact latest/context equality; no known older account
   state authorizes disclosure. Persist the complete state and context.
   A valid-shaped, pinned-program finalized contradiction (same-context
   equivocation or rollback/illegal epoch or sequence change) creates a
   durable observer quarantine mode, not an automatically retryable error. The observation must
   still be current when the same SQLite journal admits work; a newer
   concurrent observation supersedes an older one. If the program
   advanced multiple checkpoints between observations, the adapter
   checks the current exact local root/receipt/parent, not every
   intervening historical chain transition.
4. Recheck the existing signed VQCHAIN ledger, owner grant quota,
   resource ticket, revocations, actual local lease and checkpoint,
   and exact chain/owner/worker binding before the atomic reservation.
   No RPC call is held under the SQLite write lock. Recheck the owner
   grant expiration against the actual current time and observed local
   monotonic time floor before both reservation and receipt disclosure.
5. After reservation obtain another fresh chain snapshot and recheck
   local authorization immediately before calling the existing scoped
   transport. A refused/unavailable recheck keeps the durable operation
   uncertain and suppresses egress; there is no implicit retry.
6. A successful external effect is recorded exactly once in the local
   journal with the pre-dispatch chain authority evidence (including
   network, program image, PDA, finalized context/slot, epochs, sequence,
   root and receipt). Obtain another fresh observation and recheck both
   authority modes before returning the payload. An in-flight
   revocation, expiry, handoff, or unavailable RPC withholds the payload
   without erasing the original executed effect and receipt.

The final snapshot and external provider effect cannot be one atomic
Solana transaction. A revocation can race an already admitted outbound
operation after the last check. No universal exactly-once Internet
effect, cross-host DB consensus or correctness proof is claimed. The
local uncertain fence is intentionally conservative. An ordinary chain-bound
grant permits receipt reading only within the same signed current Solana/local
lease. Old payloads are retained but withheld across handoff. Explicit narrow
owner authorization is required for the separate receipt recovery path below.
The pre-existing MEDINA/2 local-only recovery path is unchanged.

The implementation reads standard finalized Solana data from a
configured observer, not validator quorum proofs. A provider that
colludes, forges all RPC responses, withholds future state, or rewrites
history beyond the observed floor is outside this trust boundary.
Independent observers/light-client verification, cross-domain atomic
commit, program audit and explicitly approved devnet lifecycle remain
release gates.

## Reproduce the local-only integration test

```sh
python -m pip install -r requirements.txt -r solana/requirements-gateway.txt
make
cd solana && npm ci --ignore-scripts && cargo build-sbf -- --locked && cd ..
MPN_SOLANA_TEST_VALIDATOR=/path/to/solana-test-validator \
MPN_SOLANA_SBF_BINARY="$PWD/solana/target/deploy/medina_peer_net_solana.so" \
python -m unittest discover -s tests -p test_solana_gateway.py -v
```

This opt-in test creates its own fresh loopback Agave ledger and random
fixture-only keys. It genesis-loads the actual SBF and uses isolated
local fixture transactions only; a real loader SetAuthority(None)
instruction verifies the immutable gate. A controlled HTTP observer
forwards valid queries to the actual validator and injects only
negative fault cases. Two separate signed worker subprocesses use
the actual gateway HTTP entrypoint and a bounded controlled observer
route. No live RPC, deployment, real wallet, funds, API credentials,
or external service is used. Existing local regression tests remain
runnable without the optional Solana SDK; the real SBF integration test
is skipped unless both executable paths are explicitly supplied.

See [the Solana program ABI](../solana/README.md), [Solana
getMultipleAccounts](https://solana.com/docs/rpc/http/getmultipleaccounts),
[commitment](https://solana.com/docs/rpc#configuring-state-commitment),
and pinned [loader state](https://docs.rs/solana-program/2.1.21/solana_program/bpf_loader_upgradeable/enum.UpgradeableLoaderState.html).

### Observed local evidence (2026-12-29)

The actual Agave 2.1.21 SBF artifact from the program review has SHA-256
`30bf3eca6c829f96e399316d8e7796dd62664fa20264103141af2bca59131c89`
(92,152-byte stripped ELF). No program source or binary was changed in
this gateway pass.

- Full Python regression: 35 test cases collected, 34 passed and the
  optional separately checked-out vLaptop process was skipped
  (68.515 seconds). A second run with that existing vLaptop fixture
  explicitly enabled passed all 9 gateway cases, including its actual
  governed observer process. All 35 distinct cases therefore passed
  across the two runs.
- Actual local SBF + subprocess gateway fixture: initially mutable
  ProgramData refused; the fixture loader finalized SetAuthority(None);
  Python/JavaScript stable ID and canonical PDA matched; eight controlled
  RPC fault cases denied. No egress until the actual chain checkpoint
  was synchronized with the local version. Finalized owner revocation
  during an admitted external request recorded one effect but withheld
  the payload. Old grant, stale cached RPC context, local-only downgrade,
  wrong epoch mapping, actual slot-expired lease, and an actual wrong
  receipt commitment were denied. A new worker at local epoch 4 / chain
  epoch 3 used a separate owner-signed grant; exact committed receipt
  replay did not dispatch again. The controlled upstream received
  exactly two requests total.
- The native program's earlier 7 Rust, 3 JavaScript ABI and actual
  local-validator lifecycle tests remain separate evidence. No production
  RPC, on-chain deployment, wallet, token, or external network action
  was performed in this gateway pass.


## Independent hardening review

The adversarial regression independently reproduced five defects against the
previous integration: accepted account context behind a known newer finalized
slot, loss of that durable floor after a malformed account read, a coherent
same-context contradiction followed by successful old-state reuse, receipt
disclosure after grant expiry during a delayed RPC, and legacy rollback
disclosure. The additional independent tests use a controlled loopback RPC,
two separate Python processes sharing the same journal, and exact earlier
public source copies where explicitly supplied. They verify no old-snapshot
admission after a newer process commits, exact context catch-up, fault quarantine
across restart, expiry denial, pending-intent promotion denial, versioned
authority mode rejection by the exact previous chain-aware process, exact
preservation of valid chain receipts and preserved-but-withheld legacy bytes.
The archived payload remains subject to private local filesystem security;
it is not an encrypted vault and is not served by the gateway.

```sh
# Optional exact public source paths from prior reviews (never production data):
MPN_AUDIT_LEGACY_SOURCE=/path/to/a48a55e-checkout MPN_AUDIT_PREV_CHAIN_SOURCE=/path/to/29d0fbba-checkout python -m unittest discover -s tests -p test_solana_independent_audit.py -v
```

No standalone API may clear a quarantine. An operator must independently
investigate the configured observer and arrange a reviewed recovery before
resuming. No guarantee is made against a malicious configured RPC that
consistently lies, an old process already holding in-memory data, an
unobserved newer chain head, or a rollback of the entire database snapshot.


## Explicit cross-epoch terminal receipt recovery

The controller-only `POST /v1/recover` route accepts signed owner authorization
for one previously committed MEDINA/3 operation. No regular grant transfers
authority across a handoff. The operator constructs authorization from exact
private journal evidence; there is no new endpoint to list prior receipt
payloads or signatures, no signing key in the gateway, no dispatch on recovery,
and no ability to recover legacy archive records or uncertain operations.

The owner authorization uses canonical JSON under the distinct
MEDINA/4:receipt-recovery domain. It binds namespace, genesis, stable agent,
tenant, deployment, route, original operation/grant/request/receipt/body
digests, original host and both original epochs, the new signed grant digest,
specific recipient key and both current epochs, exact receipt-only ticket
digest, unique nonce, and bounded validity. The recipient independently signs
the authorization digest under the recovery-request domain. A fresh
finalized observation and exact current local checkpoint/lease/delegation
authorize disclosure; old owner grant revocation neither authorizes the
old worker nor erases the retained terminal evidence. Revoking the recipient
grant or ticket stops future disclosures.

SQLite commits the signed pair and deterministic recovery receipt atomically
before returning any bytes. One prior operation and nonce identify that exact
authorization. Same authorization retries return the same original receipt,
payload and recovery receipt only while the recipient remains current.
Different recipient, ticket, nonce or authorization does not supersede the
consumed record. The gateway never re-dispatches the original provider effect
or refills a budget. This is one-shot transfer of retained evidence, not a
cross-epoch delegate grant or a universal externally atomic transaction.

The v3 database mode upgrade retains v2 local journal and archive bytes and
preserves quarantine. The exact preceding v2 binary cannot reopen it.
Stop old gateway processes before migration; privileged disk access,
snapshot rollback, already-returned payloads, an unobserved chain change
after the last finalized observation, and a fully malicious trusted RPC
remain outside the guarantee. Recovery receipts are private local evidence,
not independently server-signed Solana settlement proofs.

The real local SBF lifecycle also exercises two independently signed workers:
a first admitted controlled HTTP effect is retained when finalized revocation
withholds its response; a fresh grant alone cannot retrieve it. The exact
owner recovery authorization is consumed, the actual gateway is killed after
database commit but before response, and the restarted gateway returns the
same terminal evidence without additional transport. Negative tests cover
wrong owner/recipient/namespace/evidence, new ticket or nonce, expiry,
recipient revocation, stale local epoch, quarantine, uncertain records,
corrupted recovery receipt, and reassignment to a newly authorized later recipient.
Additional controlled tests and previous-v2 migration use
`MPN_AUDIT_PREV_V2_SOURCE=/path/to/66a53d09-checkout` alongside the
older fixture paths above. Separate processes share one local machine/journal;
physical distributed hosting or live-provider certification is not claimed.
