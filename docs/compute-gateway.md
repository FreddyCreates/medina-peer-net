# PeerNet active resource namespace (review increment)

**Status: PARTIAL — verified private, off-chain execution.** The existing VQCHAIN native model/consensus, validator hosts, static-publish path, and lifecycle API remain untouched. This optional process adds an independently authenticated, per-agent resource namespace. It is not a general VM, Solana program, public proxy, or claim that inference runs inside Solana.

## Operating environment boundary

PeerNet's native Qwen and VQCHAIN remain the foundation computation and canonical replicated agent transition machinery. The gateway's active resource namespace follows the current verified agent lifecycle: an operator-created route, a bounded owner-signed capability, and a delegated signed operation become one network resource visible to that agent, not a global computer entitlement. Persistent SQLite rows supply local lineage for resource dispatch and recovery; a receipt points to an exact finalized VQCHAIN head. No model token itself authorizes an action. This is one concrete resource plane for a future operating environment, not a substitute for the full memory, scheduler, execution, or federation planes. No claim of novel cryptographic primitives or novel generic capability namespaces.

| Surface | Actual implementation | Evidence |
|---|---|---|
| Agent authority | VQCHAIN/3 genesis owner signature; full local quorum block replay and exact latest deploy/renew command digest; paused/cancelled/completed agents denied | Signed ledger fixtures using the real chain code; high-water denies local rollback and competing head |
| Coffer-compatible identity | Solana Ed25519 base58 signature over exact canonical UTF-8 message; independent signature verification | Offline fixture matching public Coffer message contract; pending/wrong message denied |
| Internet | Operator-pinned exact HTTPS GET route; public-only DNS, pinned numeric IP, TLS hostname verification, redirects/compression denied, bounded response | Actual TLS test with a controlled loopback endpoint, synthetic DNS, local CA; no external egress during test |
| vLaptop | Exact governed observer-only loopback `POST /v1/screen/see`, per-route operator-supplied observer credential; no shell or screen mutation | Separate real public vLaptop host process at 53ffaa8380313ea44cf31ee61c00ae294f41908f, actual 320×184 virtual JPEG |
| Durable receipt | Single-host SQLite reservation before dispatch, full byte budget reservation, exact-ID replay, unknown held | Real gateway SIGKILL after controlled upstream admission, restart, one observed upstream request; concurrent duplicate fenced |
| Capsula, hosted workers, Solana program | Not connected; no verified public host authority or canonical program in this repository | No provisioning or network transactions |

The gateway's chain replay checks signatures, links and state transitions; it does not re-execute the model inference kernel itself. Trust is existing VQCHAIN quorum and correct, current operator-selected ledger. The durable high-water prevents rollback beneath previously observed history, not omission of a newer block a host has never observed.

## Run privately

Compile the original native library first. Supply the **exact trusted current VQCHAIN/3 genesis** and a locally managed complete validator ledger (such as the host's current verified validator block directory). Use a separate private journal and a trusted configuration outside Git. The service listens only on 127.0.0.1 and does not change `host.py`.

Example operator configuration (choose only your own approved route and tenant):

```json
[
  {"id":"public_docs","tenant":"studio","kind":"internet-get","target":"https://example.com/","limit":4096},
  {"id":"builder_screen","tenant":"studio","kind":"vlaptop-observe","target":"http://127.0.0.1:8789/v1/screen/see","limit":262144}
]
```

```sh
python compute_gateway.py /private/genesis.json /private/blocks /private/resource.sqlite /private/routes.json --port 8799
```

For the second route, provide `MPN_VLAPTOP_OBSERVER_builder_screen` through the owner-controlled local secret environment, using the governed observer credential only. Never substitute a legacy/native/desktop/operator credential, expose this process directly, or commit the route configuration, real journal, or keys. No proxy environment variables, URL supplied by an agent, credential forwarding, path wildcard, redirect, shell, arbitrary code, native desktop, mutation, payment or chain submission are supported. The private single-host governed vLaptop must be dedicated to the intended tenant/seat. Capsula workload or other remote worker execution needs separately certified authenticated host adapters, not a general proxy.

## Capability and receipt protocol

An owner builds `grant_message(genesis, agent, tenant, deployment, delegate, route, nonce, issued, expires, calls, bytes_limit)`. The deployment digest is the SHA256 of the canonical **actual finalized VQCHAIN deploy/renew event**. Delegate is an exact base58 Ed25519/Solana public key. Route digest binds the entire operator-selected route, including tenant, limit and destination. Nonce is unique in this genesis; TTL ≤900 seconds, calls ≤32. The content is domain-separated and owner signs its exact canonical bytes.

Existing Coffer public source documents `POST /v1/wallets/:id/sign-message` with a UTF-8 message and base58 Ed25519 signature on Solana ([public source](https://github.com/FreddyCreates/coffer/blob/55d746ccd002bbe9f0907feac4b02bcc665fd8e2/src/docs.html)). A Coffer-controlled wallet can be the genesis authority only if its decoded 32-byte address already matches that genesis authority; do not change a live genesis to force integration. The gateway never calls Coffer or exports its keys; an authorized owner uses the normal Coffer wallet policy and approval flow themselves:

```python
from compute_gateway import coffer_message, coffer_signed, invocation
# grant_payload = grant_message(...) with explicit authorized values.
# coffer_message(grant_payload) returns {"message": exact_utf8_json}
# After owner obtains completed policy-approved signature from Coffer:
signed_grant = coffer_signed("grant", grant_payload, coffer_response, owner_solana_address)
# delegate_payload = invocation(hash_obj(grant_payload), "execute", durable_request_id)
# The same independent verifier accepts a completed delegate response:
signed_request = coffer_signed("request", delegate_payload, delegate_response, delegate_solana_address)
```

The response is not trusted by label; signature is independently verified against exact message and address. No pending approval is treated as valid. Signing is off-chain ownership/authorization, **not** a Solana transaction, payment approval, on-chain program or proof of wallet balance.

Send JSON `{"grant": signed_grant, "request": signed_request}` to `POST /v1/compute`. The signed operation ID is 1–64 ASCII letters, digits, underscores or hyphens. Save it before dispatch. A grant reserves the configured maximum response bytes per operation (not actual usage) and counts every admitted attempt. Same-ID/same-grant returns one original receipt and exact body if still authorized. Use separately delegated-signed `invocation(grant_id,"receipt",id)` for recovery. A pending/uncertain operation prevents any new operation under that same grant; do not create a new grant to bypass ambiguity. No retry is inferred from GET semantics. After expiry, revocation or inactive deployment, disclosure is denied. A pending effect can have happened; no unconditional exactly-once claim. The owner can preemptively or subsequently revoke via signed `{"domain":"MEDINA/1:compute-revoke","genesis":...,"grant":...}` at `POST /v1/revoke`.

The receipt records grant/tenant/agent, request ID, route digest, verified local consensus height/head, payload byte count, SHA256, returned content type and time. It is not a cryptographic proof of upstream provenance; HTTPS authenticates the destination and the receipt commits locally observed bytes. Local data is private-by-filesystem permissions, not encrypted Coffer vault storage. Response bytes are retained in the SQLite file for same-ID retrieval and should be treated as sensitive. No retention/backup restore or multi-host fencing guarantees yet. Revoking a grant stops new requests, not already-admitted external work; the gateway records its outcome but withholds bytes after observing revoked/expired/inactive scope.

## Verify

```sh
make
PYTHONPATH=. python -m unittest discover -s tests -p test_compute_gateway.py -v
# To test the actual optional vLaptop host, use a checked-out canonical repo:
MPN_TEST_VLAPTOP_CHECKOUT=/private/vlaptop PYTHONPATH=. python -m unittest discover -s tests -p test_compute_gateway.py -v
```

No external Internet, actual Coffer key, real funds or Solana RPC is used by these checks. Before a public rollout: real independent-host worker identity and lease protocol, ingress TLS/authentication and rate limits, private DNS/network egress firewall (including platform-specific address ranges), bounded DNS resolution, process/container isolation, encrypted storage and retention, explicit live wallet ownership approval, actual on-chain program IDs and finalized state proof, and independent security review. Do not expose this service as a public relay.

## Combined branch update

Use [Active State resource integration](active-resource-integration.md) for the
current integrated CLI and MEDINA/2 host-bound grant. The standalone MEDINA/1
examples above describe the isolated original review API; the current CLI
requires an explicit integrated namespace, or an explicit local-observer-only
compatibility review mode. Do not use the original standalone review path as an
alternative production authority.
