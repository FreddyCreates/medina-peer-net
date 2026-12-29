# Medina Peer Net — Sovereign Intelligence Chain

This is the native engine contribution to Ventures, separate from the existing browser WebLLM, desktop Ollama and receipt-only Solana paths. No ICP, Ollama, llama.cpp, ONNX, or hosted inference is used. The actual Qwen3 transformer executes in our C engine. Model weights are open Qwen checkpoints, not independently trained weights. The Python host binds our C ABI; Hugging Face is only an artifact origin and its tokenizer library is used for exact text encoding/decoding. The chain takes token IDs as its consensus input.

## Build

Linux x86-64, Python 3.12, C11 compiler and make:
```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
make test
python get_model.py 4b checkpoint
python pack.py checkpoint qwen3-4b.vq --bits 4 > model-manifest.json
python runtime.py qwen3-4b.vq --tokens '[17,10,17,28]' --max-new 4
python runtime.py qwen3-4b.vq --tokenizer checkpoint/tokenizer.json --prompt 'What is two plus two?' --max-new 16
```
The 4B-Instruct-2507 source is ~8.05 GB BF16. The packed Q4 checkpoint is approximately 2.51 GB (decimal). Q8 is approximately 4.53 GB. Qwen3-8B is a compatible architecture target requiring ~16 GB BF16 and ~5 GB Q4, plus scratch and runtime memory; not a certified checkpoint. Choose enough storage. Neither weights nor keys are committed to Git. Preserve the upstream license and exact model revision; manifest records source and packed weight SHA-256s.

## Native compute

Packed VQW3-1 layout: little endian header, model dimensions, RMS epsilon and RoPE theta, then group-32 symmetric signed Q4/Q8 matrices, FP32 norm vectors. The packer reads BF16/F16/F32 SafeTensors directly and checks dimensions, offsets, duplicate tensors and finite values. All projections and embedding lookups use native quantized matrix code. Qwen3 computation includes pre-attention RMSNorm, grouped-query attention, per-head Q/K RMSNorm, split-half RoPE, causal softmax, persistent KV caches, SwiGLU MLP, residuals, final RMSNorm and tied or separate LM head. No training claim.

The C ABI has begin, bounded step, cursor, logits, and session lifetime. Each step does at most 256 projection rows or one other phase. A single attention head is still context-length work; an instruction-metered foreign VM would need smaller subdivisions. Prompt-only prefill skips the LM head. Context is capped at 32768 and combined KV allocation at 4 GiB. The C kernel currently uses IEEE float and platform libm; identical binary/platform identity is enforced by genesis, **not a cross-architecture consensus guarantee**. A canonical fixed-point or fully specified software-float implementation is needed before heterogeneous open-network consensus.

## Local native chain

A four-validator, 3-of-4 Ed25519 quorum commits actual model output token transitions. Every voting node runs the native model and checks the proposed token, previous block, height, mission cursor and resulting state digest. The model digest and engine identity are rooted in genesis; each validator has the actual weight file and computes locally. A recurring bounded mission carries prior output tokens as memory between turns. The local protocol uses deterministic greedy decoding. Every block is independently replayable. Genesis config is trusted and provisioned out of band. Start with a private test chain:

```sh
mkdir -p chains
# example token IDs for a short arithmetic prompt; use the official tokenizer for actual missions
printf '%s\n' '{"prompt":[17,10,17,28],"rounds":1,"max_new":2,"context":32,"stop":[151645,151643],"memory_tokens":0}' > mission.json
python chain.py init chains/test qwen3-4b.vq mission.json
python chain.py advance chains/test qwen3-4b.vq
python chain.py verify chains/test qwen3-4b.vq --genesis GENESIS_HASH_PRINTED_BY_INIT
```

For independent network replicas, create a **fresh** chain and move each bootstrap key into its own private node directory before any voting. Do not run both bootstrap and replica voters for the same key. Keep private keys and vote-lock databases durable and never copy or roll back live signing state.

```sh
python chain.py init chains/network qwen3-4b.vq mission.json
for i in 0 1 2 3; do python node.py replica chains/network "$i" "chains/node$i"; done
# In four separate terminals (or supervisor units):
python node.py serve chains/node0 qwen3-4b.vq --port 8600
python node.py serve chains/node1 qwen3-4b.vq --port 8601
python node.py serve chains/node2 qwen3-4b.vq --port 8602
python node.py serve chains/node3 qwen3-4b.vq --port 8603
# Coordinator runs until all bounded mission rounds are committed:
python node.py tick chains/network/genesis.json http://127.0.0.1:8600 http://127.0.0.1:8601 http://127.0.0.1:8602 http://127.0.0.1:8603 --run
```
The network can recover a lagging replica by validating and committing missing signed blocks. Validators persist one-vote locks and separate chain ledgers; incremental native KV cache is reconstructed on restart. The coordinator is replaceable, but there is no adversarial view-change or automatic leader election. Bind is loopback only; operators on separate hosts need authenticated private tunnels and independent key custody. No public network, payment, asset issuance, autonomous external shell or deployment action is enabled. The original V1 has a fixed genesis mission and token memory. The newer V2/V3 protocols below provide replicated checkpoint data and signed agent lifecycles. This is not yet a general multi-tenant agent market or a public deployment.

## Evidence and boundaries

`make test` compares Q4 and Q8 native outputs with an independent NumPy full-sequence implementation, varies row budgets, checks invalid models and bounds, runs a four-process signed-quorum chain, and starts four independent loopback HTTP validators with separate ledgers, kills one, continues with three, then restores and catches up the fourth. These tests use synthetic tiny tensors exclusively for deterministic numerical/consensus validation; they are not model capability benchmarks. Real checkpoint evidence, when present, is recorded separately. No ICP or Solana deployment is implied.

Production path: real checkpoint logits vs a full-precision runtime on representative prompts; instruction and coding benchmarks; persist portable inference checkpoints; deterministic arithmetic specification and cross-platform replays; chunked weight availability/verified ingestion; signed mission creation, scheduling and scoped project intents; decentralized peer admission/view-change and fee/storage resource controls; independent multi-host deployment. External Git or cloud software deployment must go through its own scoped authorization and verified execution, not a model token by itself.

## VQCHAIN/2 and VQCHAIN/3: model data and deployable persistent agents

New chains default to V2, which embeds the entire ordered model-data manifest (4 MiB SHA-256 chunks, exact size, complete checkpoint SHA-256) in the trusted genesis. Every validator checks the file against that manifest before signing. Private validator HTTP serves the actual weight bytes at the genesis-bound chunk endpoint. A new node can reconstruct all bytes without Hugging Face or external inference infrastructure. The destination is published only after complete verification; an interrupted transfer resumes at the last verified chunk and tolerates corrupted or unavailable peers. The checkpoint is part of genesis-committed, replicated chain data; it is not copied into each token block. To hydrate a fresh peer:

```sh
python weight_store.py chains/network/genesis.json replica.vq http://127.0.0.1:8600 --genesis-id GENESIS_ID
python node.py serve chains/node3 replica.vq --port 8603
```

V3 adds signed persistent agent deployments, bounded multi-agent scheduling, independent agent memory, pause/resume/cancel/renew, and a durable local coordinator spool. Each lifecycle instruction is an authenticated chain event validated and committed by the same 3-of-4 quorum. Each inference event is still executed independently by the validators. Both protocol versions coexist with original V1 genesis replay.

```sh
# Generate key locally in a private directory (not in source control).
AUTHORITY=$(python agents.py keygen operator.key)
GENESIS=$(python chain.py init chains/private qwen3-4b.vq mission.json --authority "$AUTHORITY")
for i in 0 1 2 3; do python node.py replica chains/private "$i" "chains/private-$i"; done
# Start 4 node.py serve processes, as above, using ports 8600-8603.
python agents.py sign operator.key "$GENESIS" 1 deploy builder --mission mission.json > deploy.json
python supervisor.py chains/private/genesis.json queue.sqlite submit deploy.json
python supervisor.py chains/private/genesis.json queue.sqlite run http://127.0.0.1:8600 http://127.0.0.1:8601 http://127.0.0.1:8602 http://127.0.0.1:8603
# In a separate terminal:
python supervisor.py chains/private/genesis.json queue.sqlite status
```

Sign the next monotonically increasing nonce for each command. Renew completed agents with a fresh bounded mission; previously retained memory carries into the new mission within its budget. The runner stays online when all agents are idle and accepts new signed submissions via its durable spool. The spool is not consensus state and must reconcile actual signed blocks; recovery after commit-before-ack is tested. Only one coordinator should actively propose at a time. Invalid or out-of-order pending commands fail closed and require operator reconciliation; the supervisor never silently alters a signed command. V3 supports up to eight agent records, one authority, and shared checkpoint execution with independently bounded contexts. No permission to execute external code or make financial transactions is given to inference output.

### Certification

The checkpoint certification script takes a real packed Qwen3-4B model and origin manifest, boots four independent validators and reconstructs one validator's full model over the private peer transport. It deploys a signed agent, pauses the bootstrap agent, and captures the actual inference quorum and independently observed state heads:

```sh
python certify_checkpoint.py qwen3-4b.vq checkpoint/tokenizer.json model-manifest.json > real-checkpoint-receipt.json
```

This is a local private network with separate ledgers and processes, not a public mainnet; the certification keys and nodes are ephemeral. Cross-host consensus, adversarial leader rotation, continuous public deployment, and multi-architecture deterministic math are not yet certified. The fixed floating-point kernel should not be promoted to a permissionless chain until independent cross-hardware consensus is proven. The checkpoint transport is bounded and integrity-checked, not a permissionless storage incentive protocol.

### Real Qwen3-4B result (private local network)

The complete upstream BF16 checkpoint at revision cdbee75f17c01a7cc42f958dc650907174af0554 was converted into 2,514,704,440 bytes of VQW3 Q4 weights; SHA-256 a39c8b5e65c5e6909de5d5083bc4f454c03df003d0b4378cbc0388b7ede0b075. The fourth validator reconstructed all 600 chunks from a peer in 21.31 seconds (including initial peer startup). All four validators signed three blocks: agent deployment, bootstrap pause, and actual inference. Each independently computed token 19 (decoded "4") from "2+2=". The inference block took 42.19 seconds including network validation. All validators reached head e3b255944a2bac6e9bc6b302074ed933b98f0ed933e9386169b752c962485d77. See the public signed real-checkpoint-receipt.json and the reproducible certificate script.

Replay independently from the exact packed file:
```sh
python verify_receipt.py real-checkpoint-receipt.json qwen3-4b.vq
```

This is an end-to-end native execution/correctness smoke test, not a test of coding or reasoning quality at scale.

## Canonical repository

Medina Peer Net is the independent infrastructure successor to Ventures' native Qwen experimentation. The initial source and signed Qwen3-4B evidence originate from ItsNotAILABS/Senda commit a26bfd911e99cc80357df26674be5dfcd231ee98, directory studio-web/native-qwen. Senda is retained unchanged. This repository owns subsequent chain, inference, agent, and peer networking development. It is public; never commit private keys, credentials, weights, private prompts or node state.

## Persistent private devnet host (production candidate)

The host is a single coordinator with four **separate native validator processes and separate persistent keys/ledgers**. Neither the model nor the agent lives in an external AI API. Every inference transition is recomputed by a validator and certified by three distinct Ed25519 keys. This is not four independent physical machines; do not market a one-host deployment as decentralized or permissionless.

```sh
pip install -r requirements.txt
make
# Generate the operator key OFF the host. Store the private key offline.
AUTHORITY=$(python agents.py keygen operator.key)
# Set a randomly generated >=32-character API bearer in the host secret manager.
export MPN_AUTHORITY_PUBLIC="$AUTHORITY" MPN_ADMIN_TOKEN
# Start; downloads/packs the pinned 4B checkpoint on first boot.
python host.py --data ./data --context 1024 --port 8080
```

The data directory must be mounted on persistent storage, with private permissions. The model, per-validator vote locks and blocks, supervisor queue, pending proposal, deployment grants and artifacts survive restart. Never delete the volume to upgrade. At first startup `/healthz` is process liveness only; `/readyz` remains 503 until actual signed token execution and at least three matching verified heads. `/status` exposes model/genesis/runtime readiness, validator counts and aggregate agent states; never prompts or operator/validator private keys. Authenticated state and submission are under `/private/*`. Set the bearer before exposing the API; use HTTPS outside loopback. If no external authority is supplied, an operator key is created in the private data volume (local development only).

```sh
# Run locally using the same pinned tokenizer. For remote use select HTTPS.
python mpnctl.py status
python mpnctl.py deploy developer --key operator.key --tokenizer data/weights/checkpoint/tokenizer.json --prompt "Design a reliable project status page" --context 1024 --max-new 512
python mpnctl.py state
python mpnctl.py build site-builder --key operator.key --tokenizer data/weights/checkpoint/tokenizer.json --prompt "Create a polished responsive personal portfolio" --context 1024 --max-new 768
```

A signed static-publish grant is bound to the exact deploy command digest, genesis, agent, tokenizer digest and byte budget. When its actual chain mission completes, the host independently verifies each quorum signature and state transition, decodes finalized tokens, validates a strict JSON file bundle, and writes an immutable content-addressed deployment with a receipt. The authenticated `/private/grant/{digest}` endpoint reports pending/published/rejected. Published files are served at `/artifacts/{artifact}/index.html` under sandbox CSP. The model does not receive credentials or shell access; this path publishes static HTML/CSS/JS only, not arbitrary backend services, GitHub pushes, package installs, or trading. Use a separate origin for untrusted app content in a public production environment. Synthetic signed-ledger tests cover artifact publishing/tampering but don't certify real-model software generation.

The supplied Dockerfile and Railway config are a deployment candidate, not a claim of an active hosted instance. Mount persistent storage at `/data`; provide adequate volume for output plus largest source shard (4B: at least 10 GB recommended; 8B: at least 15 GB recommended), memory and CPU. Four processes share the checkpoint file page cache, but each has separate KV memory. The 4B known checkpoint is the default; larger models use explicit manifest selection and separate genesis. Never switch model weights in an existing genesis. For larger contexts/weights perform resource benchmarks first.

### Bigger native checkpoints

```sh
python prepare_model.py Qwen/Qwen3-8B ./weights8 --bits 4
python host.py --data ./data8 --manifest ./weights8/manifest.json \
  --model ./weights8/model.vq --sha256 PACKED_DIGEST \
  --tokenizer ./weights8/checkpoint/tokenizer.json --tokenizer-sha256 TOKENIZER_DIGEST
```

The catalog pins Qwen3-8B, Qwen3-14B and Qwen3-32B source revisions; the converter supports dense Qwen3 layouts and per-shard resume. A pinned upstream model is not yet a certified native checkpoint; each requires an actual end-to-end conversion, native inference, and quorum test. MoE architectures are not supported. Larger models may require multi-host storage and hardware beyond a typical workstation.

### Multi-host private transport

Run validators on independent machines with a privately issued CA and unique TLS server/client identities. Bind a validator using `node.py serve ... --bind PRIVATE_IP --port 8600 --tls-ca ca.pem --tls-cert node.pem --tls-key node.key`. Plain HTTP is loopback-only. On the coordinator and weight hydration client, set `MPN_PEER_CA`, `MPN_PEER_CERT`, `MPN_PEER_KEY` to the appropriate CA, client certificate and private key files. Use HTTPS hostnames matching the certificate SANs; restrict the firewall to authorized peers. The coordinator journals the exact proposal before vote solicitation, so interruption after vote locks cannot cause a competing proposal. Never copy live validator keys; transfer only model chunks and signed blocks. Mutual TLS is locally tested (including rejection without a client certificate), but physically independent multi-host quorum, leader election/view changes, and Byzantine availability remain unverified.

### Optional native AVX2 execution lane

On Linux x86-64 with AVX2, `make avx2` builds the independent
`libvq-avx2.so`. Set `MPN_ENGINE=avx2` for **every** process in a new
private chain. The default remains scalar. The AVX2 kernel unpacks signed
Q4/Q8 group-32 weights into eight FP32 lanes, preserves per-lane accumulation
and final reduction order, and uses scalar tails. The regression checks
bit-identical full logits across four tokens, both weight formats, tied and
untied heads, and full plus partial blocks. It is a fixture test, not a real
8B model certification. Do not switch engine binaries on an existing genesis:
the actual selected library hash remains consensus-bound. No cross-machine
consensus or 8B throughput guarantee is implied.

Run `make avx2 && make test` to exercise both paths. The real 4B receipt
remains historical evidence for its original certified runtime. Qwen 8B/14B/32B
remain checkpoint targets until real weights are packed, independently executed
and quorum replayed.

### Optional scoped agent resource gateway

`compute_gateway.py` provides an opt-in, loopback-only active resource namespace
for a VQCHAIN/3 agent: owner-signed short-lived contracts, delegated exact
request signatures, a public-HTTPS allowlist, governed vLaptop screen observation,
and durable fenced receipts. It accepts the existing Coffer Solana wallet
message-signature format offline without custody access. See
[the protocol and verification boundaries](docs/compute-gateway.md).
It does not activate public Internet, Solana on-chain execution, hosted Capsula
workers, native desktop control, or financial actions.

### Integrated Active State resource continuity

The Active State continuity kernel, existing native VQCHAIN, and scoped
resource gateway now share an opt-in single-journal admission boundary.
An owner-signed active resource grant names the logical agent's namespace;
a current-host/epoch resource ticket gates dispatch, and after handoff the
new host can recover the exact original receipt without repeating the effect.
See [integrated host continuity and resource protocol](docs/active-resource-integration.md)
for the tested conservative unknown-state fence and remaining external-call race.

### Optional finalized Solana authority admission

The existing Active State capability gateway can be explicitly bound to
the independent Solana agent account in `solana/`. A signed V3 grant,
immutable program image and same-context finalized PDA, distinct local
and chain epochs, exact checkpoint lineage and durable observed slot
floor are required before scoped egress and receipt disclosure. A
chain-bound journal cannot downgrade to local-only authority.
See [configuration, protocol and verification](docs/solana-gateway-authority.md).
No public deployment or real-money execution is implied.
