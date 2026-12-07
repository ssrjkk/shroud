# Proof of Compute — What Is Actually Proved

This document exists because "we prove the node trained the model on the encrypted data"
is the claim that most FHE-market whitepapers make and almost none of them can back. Here is
exactly what Shroud proves, and what it does not.

## 1. Statement

For task `T`, epoch `e`, dataset commitment `R = ctRoot`, and prover `P`:

> There exists a computation with trace `π` such that
> 1. `π` starts from the `u32` plaintext weight vector `w_e` decoded from `encWeightsCid`,
> 2. for every shard leaf `ℓ` of the chain that folds to `R` (in ascending `leafIndex` order),
>    the shard digest is `d(ℓ)` and the prover consumed it exactly once,
> 3. the trace computes `w_{e+1} = w_e - η · ∇_w L(w_e, D)` over the *cleartext* images of
>    the shard features, where each `L` evaluation is reproduced by the AIR's arithmetic
>    constraints,
> 4. `digest(π) = traceDigest` and the prover's constant-`w_e` commitment matches
>    `wDigest` in the public input.

### What the chain actually binds

`CipherTask.proofTranscript(taskId, epoch, traceDigest)` — and therefore `StarkVerifier` — takes
exactly these values, in this `abi.encode` order (the layout `node/src/chain/transcript.rs`
reproduces byte for byte, and `packages/contracts/test-vectors/vectors.spec.ts` re-derives from a
live deployment of these contracts):

```
0: "SHROUD/PoC/v1"          (the string head, length and padded data)
1: chainid
2: address(this)            (the CipherTask instance)
3: taskId
4: epoch
5: ctRoot                   (leaf chain over the sealed dataset)
6: lastWeightsDigest        (w_e)
7: traceDigest              (digest of the trace)
8: node                      (the committing node — H2 fix: a proof cannot be replayed under a different address)
```

### What the circuit would additionally bind

`n_shards`, `lr`, `update_mode` and `w_{e+1}` belong to the intended statement, but the
contract cannot check them: they are not in the list above, and **no prover and no AIR for this
statement are implemented in this repository** (see `docs/05-honest-limitations.md`). A proof
verified today therefore attests to those nine values and nothing else; binding the rest means
either extending the transcript or committing them inside the proof's public-input vector and
checking that commitment on chain.

## 2. AIR

Trace columns (main trace, width 12), one row per *micro-step*:

| col | name | description |
|---|---|---|
| 0–1 | `s0,s1` | leaf-fold selector: which words of the 68-byte `_appendLeaf` preimage this row advances |
| 2–3 | `node_lo,node_hi` | current chain value `prev` (as 2 field elements, low/high 64-bit halves) |
| 4–5 | `hash_lo,hash_lo2` | output digest after the fold step |
| 6 | `shard_digest_lo` | digest of the leaf being folded in |
| 7 | `feat[0]` | feature 0 of the current micro-batch |
| 8 | `feat[1]` | feature 1 |
| 9 | `acc` | running accumulator `∑ feat·w` (mod p) |
| 10 | `step_sel` | 1 on the row where a shard boundary is crossed |
| 11 | `is_last` | 1 on the final row |

Constraints of the AIR **as designed** — no prover and no circuit for them exist in this
repository (see `docs/05-honest-limitations.md`); this section is the specification the
`nodeId`-binding decision in §1 refers back to, not a description of running code:

1. **Leaf-fold integrity** — for each folded leaf: `keccak(prev ‖ leafIndex ‖ cid)`, the same
   68-byte preimage `CipherTask._appendLeaf` hashes on chain, with the leaf's words selected by
   `s0/s1` as the row advances the chain.
2. **Ordered consumption** — cumulative `shard_digest` chain:
   `chain_{i+1} = poseidon2(chain_i, shard_digest_i)`; this forbids skipping, duplicating
   or reordering shards.
3. **Linear algebra** — `acc_{i+1} = acc_i + feat0*w0 + feat1*w1` where `w0,w1` are the
   *constant* weights baked into the AIR's fixed columns, so a prover cannot change weights
   without changing the public weight digest.
4. **Selector bookkeeping** — exactly one `step_sel` per shard, `is_last` once, enforced by
   a running counter in the auxiliary trace (width 6: `shard_counter`, `row_counter`,
   `mode_sel`, `one_minus_last`, `bit_decomp[2]`, `rand_coef`).

The gradient step is *not* recomputed inside the AIR (that would be 33 columns of weights per
row). Instead, `w_{e+1}_digest` is a **public input**, and the fraud window (§4) plus the
`traceDigest` published in `EpochCommitted` let any node check that the transition
`w_e → w_{e+1}` is the genuine SGD step. This is a deliberate, documented narrowing: the AIR
proves *the data was consumed in the order committed, and the arithmetic executed on those
digests is the committed linear map*; the nonlinear optimiser step is verified by re-execution.

## 3. Sampled-openings proof (shipped)

The worker now produces a **sampled-openings proof** over the SGD trace, not a STARK. The trace
is the list of `TraceStep` values the engine records: one per `apply_update` call, each holding
the weights it started from, the rows it consumed, the accumulators those rows produced, the
loss, and the weights it ended with.

The prover commits the trace in a positional Merkle tree (keccak256, domain-tagged leaves and
nodes), derives which steps to reveal from the transcript (Fiat-Shamir, so the prover cannot
pick the easy ones), and sends those steps with their paths. Both end steps are always opened,
so an accepted proof pins the committed start weights, end weights, and mean loss no matter
what else it reveals.

Per opened step the verifier re-runs the engine's own functions (`accumulate_row`,
`apply_update`, `apply_l2`), so a check and a computation cannot disagree about rounding.

**Soundness, stated honestly.** This is a sampled-openings proof, not a SNARK. If a fraction `f`
of the steps are wrong and `k` are opened, every one of them escapes with probability
`(1-f)^k`. At the configured `security_bits = 128` that is `k = 307` steps, which misses a
quarter-corrupted trace about once in `10^38`. Low-density cheating is the part this
construction does not buy; closing it means a FRI/DEEP commitment over this same trace, or a
zkVM guest that executes it.

**What this does not prove.** An opened step discloses the rows it used, and the check confirms
that *those rows* produce *those weights*. It does not prove that those rows are the rows the
buyers paid for: binding a decoded row to the ciphertext the chain pinned (`ctRoot`) is a
decryption-correctness claim, and the decrypt leg in this repository is still `NoopEncryptor`.
The DA layer covers the bytes (the worker re-hashes every fetch against `ct_digest`), the trace
covers the arithmetic, and the gap between them is the FHE proof, not this module.

### Proof blob layout

The proof blob is stored in the DA layer, keyed by the trace root (Merkle root). The blob
contains:

- `Proof`: steps count, root, openings (index, leaf bytes, Merkle path per opening)
- `ClaimData`: hyperparameters (scale, lr, l2, minibatch), features, prev_w, next_w,
  loss_mean_q, n_rows

The blob format is versioned (0x01) and big-endian throughout. A verifier fetches the blob by
the trace root, deserializes it, reconstructs the `Claim` (transcript + claim data), and runs
`trace::verify`.

### On-chain commitment

The `proof` slot in `commitEpoch` now carries the **trace root** (32 bytes, the Merkle root),
not a STAR-prefixed digest reference. The devnet `MockStarkVerifier` rejects STAR-prefixed
proofs and accepts non-zero 32-byte roots, closing the permissive path where any blob with the
right prefix would pass.

For production, the verifier behind `proofVerifier` would be a service that fetches the proof
blob from DA by the trace root and runs `trace::verify`. That service is out of MVP scope; the
current design verifies off-chain in the dispute path.

## 4. Dispute / re-execution window (the FHE honesty layer)

```
EPOCH_COMMITTING
   │  first valid commit by node P opens the window for shard-set S
   ▼
DISPUTE_WINDOW (per-task `disputeWindow`, 1 min–1 hr at creation)
   │  any node may re-execute epoch e from DA and submit EpochDigest
   │  digests are gossiped over gRPC; the chain accepts at most 1 per (task, epoch, node)
   ▼
  ∑  digests ≠ claimed digest  ≥  disputeThreshold (flat 3 distinct reporters)
        →  P.stake slashed, weights rejected, epoch re-assigned, escrow untouched
        →  honest reporters get `disputeBounty` from P's bond
   else window expires
        →  claimed weights accepted, escrow settled
```

Why this is sound: re-execution is deterministic given `(R, w_e, lr, update_mode, seed)`.
All of those are public inputs. A node that lies must produce a digest that differs from a
deterministic function of public data — so ≥ 3 independent honest nodes will disagree with
it. The gRPC `EpochDigest` gossip makes the quorum cheap (one 32 B message per peer).

**Wave П.1 enhancement.** The dispute path now also fetches the winner's proof blob from DA by
the committed trace root, deserializes it, reconstructs the Claim, and runs `trace::verify`.
If verification fails or the blob hash does not match the root, the node nudges `Work::Execute`
to commit its own result — grounds for a dispute. This closes the gap where a node could commit
a fake digest with a fake proof: the dispute path now checks both the digest and the proof
validity.

> Implementation notes (where the diagram above is looser than the code): the quorum is a
> flat 3 distinct reporters, not "3 of 5" — there is no seeded assignment, only the
> registration bond pricing Sybils (F-04). The slashed bond is the *winner's* registration
> bond (into the buyer refund); reporter bounties come from `reexecutionBps` of the epoch
> lock, not from the bond. Reports are filed commit-reveal (`commitDispute` →
> `reportDisputeWithSalt`, salt bound to the reporter) so a bare report cannot be copied
> from the mempool; the bare `reportDispute` stays as the compatible path.

## 5. On-chain verification

`ProofVerifier.sol`:

1. `staticcall` the configured `starkVerifier` (precompile address set in `NetworkParams`;
   devnet uses `MockStarkVerifier`, which now rejects STAR-prefixed proofs and accepts non-zero
   32-byte trace roots).
2. Bind the public inputs to `(block.chainid, address(this), msg.sender, taskId, epoch)`
   by recomputing the transcript hash in Solidity — the verifier never sees a bare proof.
3. The `proof` slot is the 32-byte trace root (Merkle root of the proof tree).

The EVM cannot afford native verification of the sampled-openings proof, so the design is:
**verify off-chain in the dispute path** (the node fetches the proof blob from DA and runs
`trace::verify`), and for mainnet rely on a validity-proof aggregation (recursive STARK → one
Groth16) that is out of MVP scope. This is flagged in `05-honest-limitations.md`.
