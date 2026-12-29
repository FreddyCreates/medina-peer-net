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
| `max_lag_slots` | Maximum finalized context to latest-slot lag, 0–32 slots |

Launch the original controller-owned loopback gateway using
`--active-namespace <existing namespace> --solana-authority-config <config.json>`.
The existing route configuration/observer tokens are unchanged. The
public key, network identity, program hash, and endpoint configuration
are not wallet secrets; do not put private keys or API credentials in
the config. An HTTPS call pins a public IP to the configured hostname
using normal TLS hostname verification; a loopback observer must be
under the operator's exclusive trusted control. The RPC is not a
trustless Solana light client.

Once an explicitly configured chain-bound mode is stored in the SQLite
journal, opening it as MEDINA/1 or MEDINA/2 is refused. Any subsequent
configuration fingerprint change is also refused; a future reviewed
migration must preserve prior authority/slot evidence. Existing code
that predates this schema does not enforce the pin: stop older binaries
before using the upgraded journal. MEDINA/1 and MEDINA/2 remain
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
3. Verify the latest finalized slot, block time, genesis again and
   exact account invariants. Persist complete account state and context
   while rejecting decreasing epoch/sequence/commit slot or changes
   without the corresponding epoch/sequence. The observation must
   still be current when the same SQLite journal admits work; a newer
   concurrent observation supersedes an older one. If the program
   advanced multiple checkpoints between observations, the adapter
   checks the current exact local root/receipt/parent, not every
   intervening historical chain transition.
4. Recheck the existing signed VQCHAIN ledger, owner grant quota,
   resource ticket, revocations, actual local lease and checkpoint,
   and exact chain/owner/worker binding before the atomic reservation.
   No RPC call is held under the SQLite write lock.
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
local uncertain fence is intentionally conservative. A chain-bound
receipt is readable only within the same signed current Solana/local
lease. Old payloads are retained but withheld across handoff;
releasing them to a different host requires a future explicit
owner-authorized receipt-recovery protocol, not a silent local-only
fallback. The pre-existing MEDINA/2 local-only recovery path is unchanged.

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
