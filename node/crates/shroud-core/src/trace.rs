//! A proof that one epoch ran the way the digest says it ran.
//!
//! # What this replaces
//!
//! Until now `commitEpoch` carried a 32-byte *reference*: a domain-tagged hash of the trace
//! digest with a `STAR` prefix ([`crate::transcript::proof_reference`]). The devnet verifier
//! accepts it on the strength of that prefix. It binds a claim to an epoch and to nothing
//! else: it does not say the weights moved according to the update rule, that the gradients
//! came from the pinned rows, or that the loss is the loss of those weights. A node could
//! commit any digest and the chain had no way to tell.
//!
//! # What this is
//!
//! The execution trace of an epoch is the list of [`TraceStep`] values the engine records:
//! one per `apply_update` call, each holding the weights it started from, the rows it
//! consumed, the accumulators those rows produced, the loss, and the weights it ended with.
//! The prover commits that list in a positional Merkle tree, derives which steps to reveal
//! from the transcript it is proving (so it cannot pick the easy ones), and sends those
//! steps with their paths.
//!
//! Per opened step the verifier re-runs the engine's own functions, so a check and a
//! computation cannot disagree about rounding:
//!
//! * the accumulators and the loss delta follow from `before` and `values`
//!   ([`crate::sgd::accumulate_row`]);
//! * `after` follows from those accumulators under [`crate::sgd::apply_update`], which also
//!   zeroes them;
//! * the path binds the step to the committed root, and adjacent opened steps must agree on
//!   the weights and the running loss between them.
//!
//! The anchors are where the soundness comes from. The step count must equal
//! `ceil(n_rows / minibatch)`; step 0 starts at the committed `prev_weights` and carries the
//! whole loss so far; the last step ends — after the epoch's single L2 shrink — at the
//! committed `next_weights`, and its running loss divides to the committed mean.
//!
//! # Soundness, stated honestly
//!
//! This is a sampled-openings proof, not a SNARK. Both end steps are always opened, so an
//! accepted proof pins the committed start weights, the committed end weights and the committed
//! mean loss no matter what else it reveals; an epoch whose aggregate is wrong cannot be proved
//! at all. What sampling decides is whether a *middle* step that contradicts its neighbours gets
//! seen: if a fraction `f` of the steps are wrong and `k` are opened, every one of them escapes
//! with probability `(1-f)^k`. At the configured `security_bits = 128` that is `k = 307` steps,
//! which misses a quarter-corrupted trace about once in `10^38` and a one-in-a-thousand
//! corruption about a quarter of the time. Low-density cheating is the part this construction
//! does not buy, and the count is a parameter with that number attached rather than a claim of
//! proof-system soundness. Closing it means a FRI/DEEP commitment over this same trace, or a
//! zkVM guest that executes it — which is why this module lives in the portable core.
//!
//! # What this does not prove
//!
//! An opened step discloses the rows it used, and the check confirms that *those rows* produce
//! *those weights*. It does not prove that those rows are the rows the buyers paid for: binding
//! a decoded row to the ciphertext the chain pinned (`ctRoot`) is a decryption-correctness claim,
//! and the decrypt leg in this repository is still `NoopEncryptor`. The DA layer covers the
//! bytes (the worker re-hashes every fetch against `ct_digest`), the trace covers the arithmetic,
//! and the gap between them is the FHE proof, not this module.
//!
//! Nothing here is zero-knowledge: an opened step discloses quantised training values, which
//! are confidential only under the existing assumption that ciphertext decoding requires the
//! shard's key holders. `NoopEncryptor` does not honour that assumption yet, and this module
//! does not pretend otherwise.

use crate::error::{CoreError, Result};
use crate::hash::keccak256;
use crate::sgd::{accumulate_row, apply_l2, apply_update, SgdParams, TraceStep};

/// Domain tag of a trace leaf, so a leaf hash cannot be replayed as a tree node.
pub const LEAF_MAGIC: &[u8] = b"SHROUD/POC-LEAF/v1\0";
/// Domain tag of a tree node, bound to its own index so no two positions collide.
pub const NODE_MAGIC: &[u8] = b"SHROUD/POC-NODE/v1\0";
/// Domain tag of the opening derivation.
pub const OPEN_MAGIC: &[u8] = b"SHROUD/POC-OPEN/v1";
/// Marks a padded position, which is never a real step and is never opened.
pub const PAD_MAGIC: &[u8] = b"SHROUD/POC-PAD/v1\0";

/// The public statement a proof is bound to.
///
/// `transcript` is [`crate::transcript::proof_transcript`]: chain id, task, epoch, `ctRoot`,
/// both weight digests, the trace digest and the node address, ABI-encoded and hashed. It is
/// what the openings are keyed on, so a proof cannot be lifted to another epoch or another
/// node.
#[derive(Debug, Clone, Copy)]
pub struct Claim<'a> {
    /// The public input the proof is bound to.
    pub transcript: [u8; 32],
    /// Hyperparameters, needed to re-run the update rule.
    pub params: &'a SgdParams,
    /// Lane count, including the label lane.
    pub features: usize,
    /// Weights the epoch started from.
    pub prev_w: &'a [i64],
    /// Weights the epoch must end with.
    pub next_w: &'a [i64],
    /// Mean quantised loss, as committed in the trace digest.
    pub loss_mean_q: i128,
    /// Rows the epoch consumed.
    pub n_rows: u64,
}

/// One revealed step and the path that binds it to the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opening {
    /// Index of the step in the trace.
    pub index: u32,
    /// The step's canonical encoding; its hash is the leaf. See [`encode_step`].
    pub leaf: Vec<u8>,
    /// Sibling hashes from the leaf upward, one per level.
    pub path: Vec<[u8; 32]>,
}

/// A proof of one epoch's execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// Total steps in the trace, i.e. the number of leaves.
    pub steps: u32,
    /// Root of the positional Merkle tree over all step leaves.
    pub root: [u8; 32],
    /// The revealed steps, in ascending index order.
    pub openings: Vec<Opening>,
}

/// How many steps to open for a target level against a `f = 1/4` cheat fraction.
///
/// `(1-f)^k <= 2^-bits` with `f = 1/4` gives `k >= bits / log2(4/3)`, i.e. about `2.4 * bits`.
/// Never more than the trace has, and never fewer than its two anchors: a 3-step trace is
/// checked completely, which beats sampling.
#[must_use]
pub fn openings_for(steps: usize, security_bits: u32) -> usize {
    let want = (security_bits as usize).saturating_mul(12) / 5;
    steps.min(want.max(2))
}

/// Number of update calls an epoch of `n_rows` rows makes.
#[must_use]
pub fn step_count(n_rows: u64, minibatch: usize) -> u64 {
    if minibatch == 0 {
        return n_rows;
    }
    let m = minibatch as u64;
    n_rows.div_ceil(m)
}

/// Rows the step at `index` must cover: `minibatch`, less the remainder carried by the last one.
///
/// The update rule divides by the batch size, so a revealed step that could pick its own `rows`
/// would let the prover pick the divisor. When sampling reveals a step whose neighbours stay
/// closed, nothing else in the proof says how many rows went into it — this is what does.
#[must_use]
pub fn rows_of_step(index: usize, steps: usize, n_rows: u64, minibatch: usize) -> u64 {
    let m = minibatch.max(1) as u64;
    if index + 1 < steps {
        m
    } else {
        n_rows.saturating_sub(m.saturating_mul((steps as u64).saturating_sub(1)))
    }
}

/// Canonical bytes of a step: the whole relation, in a fixed order.
///
/// Layout: `index u32 | rows u64 | features u32 | before i64[features] | grad i128[features]
/// | loss_delta i128 | loss_running i128 | values u64[rows*features] | after i64[features]`.
/// Every integer is big-endian, matching the hash preimages in `transcript.rs`; the little-endian
/// order in `weights.rs` and `shard.rs` belongs to file formats, not to digests. An encoding the
/// prover picks for itself would be a consensus bug, so it is fixed here and checked by
/// [`decode_step`] rejecting anything else of the same length.
#[must_use]
pub fn encode_step(step: &TraceStep) -> Vec<u8> {
    let features = step.grad.len();
    let mut buf = Vec::with_capacity(48 + 8 * features + 32 + 8 * step.values.len());
    buf.extend_from_slice(&step.index.to_be_bytes());
    buf.extend_from_slice(&step.rows.to_be_bytes());
    buf.extend_from_slice(&(features as u32).to_be_bytes());
    for v in &step.before {
        buf.extend_from_slice(&v.to_be_bytes());
    }
    for v in &step.grad {
        buf.extend_from_slice(&v.to_be_bytes());
    }
    buf.extend_from_slice(&step.loss_delta.to_be_bytes());
    buf.extend_from_slice(&step.loss_running.to_be_bytes());
    for v in &step.values {
        buf.extend_from_slice(&v.to_be_bytes());
    }
    for v in &step.after {
        buf.extend_from_slice(&v.to_be_bytes());
    }
    buf
}

/// Inverse of [`encode_step`]. Performs no arithmetic, only bounds-checked reading.
pub fn decode_step(bytes: &[u8]) -> Result<TraceStep> {
    let malformed = |reason: &'static str| CoreError::Malformed {
        offset: 0,
        reason: reason.to_string(),
    };
    if bytes.len() < 24 {
        return Err(malformed("short trace leaf"));
    }
    let index = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let rows = u64::from_be_bytes([
        bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
    ]);
    let features = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    if features == 0 {
        return Err(malformed("zero features in trace leaf"));
    }
    let mut at = 16usize;
    let before = read_i64s(bytes, features, &mut at, malformed)?;
    let grad = read_i128s(bytes, features, &mut at, malformed)?;
    let loss_delta = read_i128s(bytes, 1, &mut at, malformed)?[0];
    let loss_running = read_i128s(bytes, 1, &mut at, malformed)?[0];
    let values_len = rows
        .checked_mul(features as u64)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| malformed("trace leaf row count"))?;
    let values = read_u64s(bytes, values_len, &mut at, malformed)?;
    let after = read_i64s(bytes, features, &mut at, malformed)?;
    if at != bytes.len() {
        return Err(malformed("trailing bytes in trace leaf"));
    }
    Ok(TraceStep {
        index,
        rows,
        before,
        grad,
        loss_delta,
        loss_running,
        values,
        after,
    })
}

fn read_i64s(
    bytes: &[u8],
    count: usize,
    at: &mut usize,
    malformed: fn(&'static str) -> CoreError,
) -> Result<Vec<i64>> {
    let need = count * 8;
    if *at + need > bytes.len() {
        return Err(malformed("truncated lanes in trace leaf"));
    }
    let mut out = Vec::with_capacity(count);
    for chunk in bytes[*at..*at + need].chunks_exact(8) {
        out.push(i64::from_be_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]));
    }
    *at += need;
    Ok(out)
}

fn read_u64s(
    bytes: &[u8],
    count: usize,
    at: &mut usize,
    malformed: fn(&'static str) -> CoreError,
) -> Result<Vec<u64>> {
    let need = count * 8;
    if *at + need > bytes.len() {
        return Err(malformed("truncated values in trace leaf"));
    }
    let mut out = Vec::with_capacity(count);
    for chunk in bytes[*at..*at + need].chunks_exact(8) {
        out.push(u64::from_be_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]));
    }
    *at += need;
    Ok(out)
}

fn read_i128s(
    bytes: &[u8],
    count: usize,
    at: &mut usize,
    malformed: fn(&'static str) -> CoreError,
) -> Result<Vec<i128>> {
    let need = count * 16;
    if *at + need > bytes.len() {
        return Err(malformed("truncated accumulators in trace leaf"));
    }
    let mut out = Vec::with_capacity(count);
    for chunk in bytes[*at..*at + need].chunks_exact(16) {
        let mut word = [0u8; 16];
        word.copy_from_slice(chunk);
        out.push(i128::from_be_bytes(word));
    }
    *at += need;
    Ok(out)
}

/// Hash of a step's encoding, in the leaf domain.
#[must_use]
pub fn leaf_hash(bytes: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(LEAF_MAGIC.len() + bytes.len());
    buf.extend_from_slice(LEAF_MAGIC);
    buf.extend_from_slice(bytes);
    keccak256(&buf)
}

/// Hash of a padded position: distinct from every real leaf by construction.
#[must_use]
pub fn pad_leaf() -> [u8; 32] {
    keccak256(PAD_MAGIC)
}

/// Hash of a tree node, bound to its index so no two positions collide.
fn node_hash(index: u64, left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(NODE_MAGIC.len() + 72);
    buf.extend_from_slice(NODE_MAGIC);
    buf.extend_from_slice(&index.to_be_bytes());
    buf.extend_from_slice(&left);
    buf.extend_from_slice(&right);
    keccak256(&buf)
}

/// The leaves, padded to a power of two, in a `2 * n` array with the root at index 1.
fn build_tree(leaves: &[[u8; 32]]) -> (Vec<[u8; 32]>, usize) {
    let n = leaves.len().max(1).next_power_of_two();
    let mut nodes = vec![pad_leaf(); 2 * n];
    nodes[n..n + leaves.len()].copy_from_slice(leaves);
    for i in (1..n).rev() {
        nodes[i] = node_hash(i as u64, nodes[2 * i], nodes[2 * i + 1]);
    }
    (nodes, n)
}

/// Root of the trace commitment.
#[must_use]
pub fn trace_root(steps: &[TraceStep]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = steps.iter().map(|s| leaf_hash(&encode_step(s))).collect();
    build_tree(&leaves).0[1]
}

/// Which steps get revealed: both anchors first, then the count filled in from the transcript.
///
/// The anchors are what bind a proof to a claim, so they are not the prover's to leave closed.
/// The rest come from a hash of transcript and root, which the prover cannot steer: changing the
/// trace changes the root, and the root changes the picks. Duplicates are skipped, so `count`
/// means `count` distinct steps — at least `min(steps, 2)` of them, always including step 0.
#[must_use]
pub fn opening_indices(
    transcript: &[u8; 32],
    root: &[u8; 32],
    steps: usize,
    count: usize,
) -> Vec<usize> {
    if steps == 0 {
        return Vec::new();
    }
    let mut out: Vec<usize> = Vec::with_capacity(count.max(2).min(steps));
    out.push(0);
    if steps > 1 {
        out.push(steps - 1);
    }
    let want = count.clamp(out.len(), steps);
    let mut base = Vec::with_capacity(OPEN_MAGIC.len() + 64);
    base.extend_from_slice(OPEN_MAGIC);
    base.extend_from_slice(transcript);
    base.extend_from_slice(root);
    let mut attempt = 0u32;
    while out.len() < want {
        let mut buf = base.clone();
        buf.extend_from_slice(&attempt.to_be_bytes());
        let h = keccak256(&buf);
        let mut word = [0u8; 8];
        word.copy_from_slice(&h[..8]);
        let index =
            usize::try_from(u64::from_be_bytes(word) % steps as u64).unwrap_or_else(|_| steps - 1);
        if !out.contains(&index) {
            out.push(index);
        }
        attempt = attempt.wrapping_add(1);
    }
    out.sort_unstable();
    out
}

/// Commit a trace and reveal the derived openings.
#[must_use]
pub fn prove(steps: &[TraceStep], transcript: &[u8; 32], count: usize) -> Proof {
    let leaves: Vec<[u8; 32]> = steps.iter().map(|s| leaf_hash(&encode_step(s))).collect();
    let (nodes, n) = build_tree(&leaves);
    let indices = opening_indices(transcript, &nodes[1], steps.len(), count);
    let openings = indices
        .into_iter()
        .map(|index| {
            let mut pos = n + index;
            let mut path = Vec::with_capacity(n.trailing_zeros() as usize);
            while pos > 1 {
                let sib = if pos % 2 == 0 { pos + 1 } else { pos - 1 };
                path.push(nodes[sib]);
                pos /= 2;
            }
            Opening {
                index: index as u32,
                leaf: encode_step(&steps[index]),
                path,
            }
        })
        .collect();
    Proof {
        steps: steps.len() as u32,
        root: nodes[1],
        openings,
    }
}

/// Walk one opening's path up to a root.
fn path_root(leaf: &[u8], index: usize, n: usize, path: &[[u8; 32]]) -> [u8; 32] {
    let mut cur = leaf_hash(leaf);
    let mut pos = n + index;
    for sibling in path {
        cur = if pos % 2 == 0 {
            node_hash((pos / 2) as u64, cur, *sibling)
        } else {
            node_hash((pos / 2) as u64, *sibling, cur)
        };
        pos /= 2;
    }
    cur
}

/// Check a proof against its claim.
///
/// `Ok(())` means every opened step is arithmetically consistent under the engine's own
/// functions, the openings chain where they are adjacent, and the revealed ends reconnect to
/// the committed weights and loss.
pub fn verify(proof: &Proof, claim: &Claim<'_>) -> Result<()> {
    let malformed = |reason: &'static str| CoreError::Malformed {
        offset: 0,
        reason: reason.to_string(),
    };
    let features = claim.features;
    // Two lanes is the floor: one input plus the label. Below that there is no row to read, and
    // `chunks_exact` on a zero-width chunk is a panic rather than a rejection.
    if features < 2 {
        return Err(CoreError::ShapeMismatch {
            got_rows: 0,
            got_cols: features,
            want_rows: 1,
            want_cols: 2,
        });
    }
    let want = step_count(claim.n_rows, claim.params.minibatch);
    if u64::from(proof.steps) != want || want == 0 {
        return Err(CoreError::ShapeMismatch {
            got_rows: proof.steps as usize,
            got_cols: features,
            want_rows: want as usize,
            want_cols: features,
        });
    }
    let steps = want as usize;
    let n = steps.next_power_of_two();
    let s = i128::from(claim.params.scale);
    // The prover does not get to choose what gets looked at. Without this check it could open
    // the two anchors, whose arithmetic is the easiest part to satisfy, and leave every middle
    // step unchecked. The comparison also bounds the indices and rules out an empty opening set,
    // which would otherwise verify by running no iterations at all.
    let expected = opening_indices(&claim.transcript, &proof.root, steps, proof.openings.len());
    let revealed: Vec<usize> = proof
        .openings
        .iter()
        .map(|o| usize::try_from(o.index).unwrap_or(usize::MAX))
        .collect();
    if revealed != expected {
        return Err(malformed(
            "openings are not the ones this transcript derives",
        ));
    }
    let mut previous: Option<(usize, Vec<i64>, i128)> = None;
    for opening in &proof.openings {
        let index = usize::try_from(opening.index).map_err(|_| malformed("opening index"))?;
        if path_root(&opening.leaf, index, n, &opening.path) != proof.root {
            return Err(CoreError::Backend(
                "merkle path does not reach the committed root".to_string(),
            ));
        }
        let step = decode_step(&opening.leaf)?;
        let rows = usize::try_from(step.rows).map_err(|_| malformed("step row count"))?;
        if step.index != opening.index
            || step.before.len() != features
            || step.after.len() != features
            || step.grad.len() != features
            || step.values.len() != rows.saturating_mul(features)
        {
            return Err(CoreError::ShapeMismatch {
                got_rows: rows,
                got_cols: step.before.len(),
                want_rows: features,
                want_cols: features,
            });
        }
        if step.rows != rows_of_step(index, steps, claim.n_rows, claim.params.minibatch) {
            return Err(malformed(
                "revealed step covers a different batch than the epoch shape",
            ));
        }
        // Re-run the batch. `before` is frozen for the whole batch, exactly as in the engine:
        // the weights only move when the accumulators are applied.
        let mut acc = vec![0i128; features];
        let mut delta = 0i128;
        for row in step.values.chunks_exact(features) {
            accumulate_row(&step.before, &mut acc, &mut delta, row, s)?;
        }
        if acc != step.grad || delta != step.loss_delta {
            return Err(CoreError::Backend(
                "accumulators do not follow from the revealed rows".to_string(),
            ));
        }
        let mut moved = step.before.clone();
        let mut drain = acc.clone();
        apply_update(&mut moved, &mut drain, step.rows, claim.params.lr_q16, s)?;
        if moved != step.after || drain.iter().any(|v| *v != 0) {
            return Err(CoreError::Backend(
                "the update rule does not produce the claimed weights".to_string(),
            ));
        }
        if step.loss_running < delta {
            return Err(malformed("running loss below this step's delta"));
        }
        if index == 0 {
            if step.before != claim.prev_w {
                return Err(CoreError::Backend(
                    "step 0 does not start at the committed weights".to_string(),
                ));
            }
            if step.loss_running != delta {
                return Err(malformed("step 0 must carry the whole loss so far"));
            }
        }
        if let Some((prev_index, prev_after, prev_loss)) = &previous {
            if step.loss_running < *prev_loss {
                return Err(malformed("running loss went backwards between openings"));
            }
            if index == prev_index + 1 {
                if step.before != *prev_after {
                    return Err(CoreError::Backend(
                        "adjacent opened steps disagree on the weights between them".to_string(),
                    ));
                }
                if step.loss_running - *prev_loss != delta {
                    return Err(malformed("adjacent opened steps disagree on the loss"));
                }
            }
        }
        previous = Some((index, step.after.clone(), step.loss_running));
        if index == steps - 1 {
            let mut ended = step.after.clone();
            if claim.params.l2_q16 != 0 {
                apply_l2(&mut ended, claim.params.l2_q16)?;
            }
            if ended != claim.next_w {
                return Err(CoreError::Backend(
                    "the last step does not end at the committed weights".to_string(),
                ));
            }
            if step.loss_running / i128::from(claim.n_rows.max(1)) != claim.loss_mean_q {
                return Err(CoreError::Backend(
                    "the trace's running loss disagrees with the committed mean".to_string(),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sgd::{run_epoch, ShardView};

    const FEATURES: usize = 3;

    fn params() -> SgdParams {
        SgdParams {
            scale: 10_000,
            lr_q16: 327,
            l2_q16: 0,
            minibatch: 4,
        }
    }

    /// `rows` rows of two inputs and a label, nothing special about them.
    fn values_for(rows: u64) -> Vec<u64> {
        (0..rows * FEATURES as u64)
            .map(|i| 10_000 + i * 37)
            .collect()
    }

    struct Harness {
        steps: Vec<TraceStep>,
        prev_w: Vec<i64>,
        next_w: Vec<i64>,
        loss_mean_q: i128,
        n_rows: u64,
        transcript: [u8; 32],
    }

    fn harness_at(rows: u64) -> Harness {
        let values = values_for(rows);
        let shards = [ShardView {
            rows: rows as u32,
            values: &values,
        }];
        let prev_w = vec![0i64; FEATURES];
        let (out, steps) = crate::sgd::run_epoch_traced(&params(), FEATURES, &prev_w, &shards)
            .expect("epoch runs");
        Harness {
            steps,
            prev_w,
            next_w: out.weights.clone(),
            loss_mean_q: out.loss_mean_q,
            n_rows: rows,
            transcript: keccak256(b"SHROUD/POC/test"),
        }
    }

    /// Eight rows at minibatch 4: two update calls, the smallest trace with a step to hide.
    fn harness() -> Harness {
        harness_at(8)
    }

    fn claim_of<'a>(h: &'a Harness, p: &'a SgdParams) -> Claim<'a> {
        Claim {
            transcript: h.transcript,
            params: p,
            features: FEATURES,
            prev_w: &h.prev_w,
            next_w: &h.next_w,
            loss_mean_q: h.loss_mean_q,
            n_rows: h.n_rows,
        }
    }

    #[test]
    fn tracing_changes_what_the_epoch_computes_nowhere() {
        let values = values_for(8);
        let shards = [ShardView {
            rows: 8,
            values: &values,
        }];
        let prev_w = vec![0i64; FEATURES];
        let plain = run_epoch(&params(), FEATURES, &prev_w, &shards).expect("untraced");
        let (traced, _) =
            crate::sgd::run_epoch_traced(&params(), FEATURES, &prev_w, &shards).expect("traced");
        assert_eq!(plain, traced);
    }

    #[test]
    fn the_step_count_and_its_row_budget_are_forced_by_the_epoch_shape() {
        let h = harness();
        assert_eq!(h.steps.len(), 2, "8 rows at minibatch 4");
        assert_eq!(step_count(8, 4), 2);
        assert_eq!(step_count(9, 4), 3, "a partial batch is still an update");
        assert_eq!(step_count(0, 4), 0);

        assert_eq!(rows_of_step(0, 2, 8, 4), 4);
        assert_eq!(rows_of_step(1, 2, 8, 4), 4);
        assert_eq!(rows_of_step(0, 3, 9, 4), 4, "only the last step is partial");
        assert_eq!(rows_of_step(2, 3, 9, 4), 1);
        assert_eq!(
            rows_of_step(0, 1, 3, 8),
            3,
            "one batch larger than the epoch"
        );
        assert_eq!(
            rows_of_step(7, 8, 8, 0),
            1,
            "minibatch 0 means one row per update"
        );

        assert_eq!(
            openings_for(3, 128),
            3,
            "a short trace is checked completely"
        );
        assert_eq!(
            openings_for(1_000, 128),
            307,
            "about 2.4 openings per security bit"
        );
        assert_eq!(
            openings_for(1_000, 0),
            2,
            "never fewer than the two anchors"
        );
    }

    #[test]
    fn an_honest_proof_verifies_when_every_step_is_opened() {
        let h = harness();
        let p = params();
        let claim = claim_of(&h, &p);
        let all = prove(&h.steps, &h.transcript, h.steps.len());
        assert_eq!(all.openings.len(), 2);
        verify(&all, &claim).expect("complete check passes");
    }

    #[test]
    fn both_ends_are_opened_even_when_one_step_is_asked_for() {
        let h = harness_at(12);
        let p = params();
        let claim = claim_of(&h, &p);
        assert_eq!(h.steps.len(), 3, "12 rows at minibatch 4");
        let proof = prove(&h.steps, &h.transcript, 1);
        let idx: Vec<u32> = proof.openings.iter().map(|o| o.index).collect();
        assert_eq!(idx, vec![0, 2], "the anchors are not optional");
        verify(&proof, &claim).expect("a proof that skips the middle still checks both ends");
        let mut hidden = proof.clone();
        hidden.openings.pop();
        assert!(
            verify(&hidden, &claim).is_err(),
            "an anchor cannot be hidden"
        );
    }

    #[test]
    fn the_prover_cannot_choose_which_steps_get_looked_at() {
        let h = harness_at(16);
        let p = params();
        let claim = claim_of(&h, &p);
        assert_eq!(h.steps.len(), 4, "16 rows at minibatch 4");
        // Open the last step's easier neighbour instead of the last step itself: same root, same
        // leaves, same count. The forgery is internally consistent in every other way, so only
        // the transcript-derived choice can reject it, and it does so before any arithmetic.
        let full = prove(&h.steps, &h.transcript, h.steps.len());
        let mut forged = prove(&h.steps, &h.transcript, 2);
        forged.openings[1] = full.openings[1].clone();
        let err = verify(&forged, &claim).expect_err("a self-chosen opening set is rejected");
        assert!(
            format!("{err:?}").contains("openings are not the ones"),
            "{err:?}"
        );
    }

    #[test]
    fn an_empty_opening_set_verifies_nothing() {
        let h = harness();
        let p = params();
        let mut bare = prove(&h.steps, &h.transcript, h.steps.len());
        bare.openings.clear();
        // Without the derivation check this proof runs zero iterations of the opening loop and
        // returns Ok: a trace commitment and nothing else, which is the old reference's shape.
        let err = verify(&bare, &claim_of(&h, &p))
            .expect_err("a proof that reveals nothing proves nothing");
        assert!(
            format!("{err:?}").contains("openings are not the ones"),
            "{err:?}"
        );
    }

    #[test]
    fn the_opening_set_is_deterministic_and_holds_the_ends() {
        let h = harness();
        let root = trace_root(&h.steps);
        let a = opening_indices(&h.transcript, &root, 16, 6);
        assert_eq!(
            a,
            opening_indices(&h.transcript, &root, 16, 6),
            "deterministic"
        );
        assert_eq!(a.len(), 6);
        let mut sorted = a.clone();
        sorted.dedup();
        assert_eq!(sorted.len(), 6, "distinct");
        assert!(a.iter().all(|i| *i < 16));
        assert_eq!(a[0], 0);
        assert_eq!(a[5], 15, "the last step is always in the set");
        assert_eq!(
            opening_indices(&h.transcript, &root, 4, 40).len(),
            4,
            "capped"
        );
        assert_eq!(opening_indices(&h.transcript, &root, 1, 8), vec![0]);
        assert_eq!(opening_indices(&h.transcript, &root, 9, 1), vec![0, 8]);
        assert!(opening_indices(&h.transcript, &root, 0, 8).is_empty());
    }

    #[test]
    fn a_step_cannot_dress_up_a_different_batch_size() {
        let h = harness();
        let p = params();
        let claim = claim_of(&h, &p);
        // The second step owes rows 4..8. Hand over one row instead: the leaf stays internally
        // consistent and the update rule divides by whatever the step claims, so without this
        // assertion the divisor would be the prover's choice whenever sampling opens only this
        // step and leaves its neighbours closed.
        let mut steps = h.steps.clone();
        steps[1].rows = 1;
        steps[1].values.truncate(FEATURES);
        let proof = prove(&steps, &h.transcript, steps.len());
        let err = verify(&proof, &claim).expect_err("a forged batch size is rejected");
        assert!(format!("{err:?}").contains("different batch"), "{err:?}");
    }

    #[test]
    fn a_rehashed_lie_still_fails() {
        let h = harness();
        let p = params();
        let claim = claim_of(&h, &p);
        // Tamper semantically, then re-prove: the root and the paths are consistent with the
        // forged trace, so nothing but the arithmetic and the anchors can reject it.
        for field in 0..4 {
            let mut steps = h.steps.clone();
            match field {
                0 => steps[0].before[1] += 1,
                1 => steps[0].grad[0] += 1,
                2 => steps[0].values[0] += 1,
                _ => steps[1].after[2] += 1,
            }
            let proof = prove(&steps, &h.transcript, steps.len());
            assert!(
                verify(&proof, &claim).is_err(),
                "forged field {field} got through"
            );
        }
    }

    #[test]
    fn a_byte_flip_in_an_opening_breaks_its_path() {
        let h = harness();
        let p = params();
        let claim = claim_of(&h, &p);
        let base = prove(&h.steps, &h.transcript, h.steps.len());
        let mut tampered = base.clone();
        tampered.openings[0].leaf[16] ^= 0x01;
        let err = verify(&tampered, &claim).expect_err("transport tampering rejected");
        assert!(format!("{err:?}").contains("merkle path"), "{err:?}");
    }

    #[test]
    fn a_wrong_step_count_a_wrong_root_and_a_wrong_end_are_all_rejected() {
        let h = harness();
        let p = params();
        let claim = claim_of(&h, &p);
        let base = prove(&h.steps, &h.transcript, h.steps.len());

        let mut fewer = base.clone();
        fewer.steps -= 1;
        assert!(verify(&fewer, &claim).is_err(), "step count is forced");

        let mut other_root = base.clone();
        other_root.root = [7u8; 32];
        assert!(
            verify(&other_root, &claim).is_err(),
            "root is not the trace's"
        );

        let mut next = h.next_w.clone();
        next[0] += 1;
        let mut wrong_end = claim_of(&h, &p);
        wrong_end.next_w = &next;
        assert!(
            verify(&base, &wrong_end).is_err(),
            "the last step is anchored"
        );
    }

    #[test]
    fn the_l2_shrink_is_part_of_the_end_anchor() {
        let mut p = params();
        p.l2_q16 = 32_768;
        let values = values_for(8);
        let shards = [ShardView {
            rows: 8,
            values: &values,
        }];
        let prev_w = vec![0i64; FEATURES];
        let (out, steps) =
            crate::sgd::run_epoch_traced(&p, FEATURES, &prev_w, &shards).expect("epoch runs");
        let last = &steps[steps.len() - 1];
        assert_ne!(last.after, out.weights, "the shrink must move a lane");
        let transcript = keccak256(b"SHROUD/POC/decay");
        let proof = prove(&steps, &transcript, steps.len());
        let claim = Claim {
            transcript,
            params: &p,
            features: FEATURES,
            prev_w: &prev_w,
            next_w: &out.weights,
            loss_mean_q: out.loss_mean_q,
            n_rows: 8,
        };
        verify(&proof, &claim).expect("an epoch with weight decay checks");
        let forgot = Claim {
            transcript,
            params: &p,
            features: FEATURES,
            prev_w: &prev_w,
            next_w: &last.after,
            loss_mean_q: out.loss_mean_q,
            n_rows: 8,
        };
        assert!(verify(&proof, &forgot).is_err(), "the anchor is post-L2");
    }

    #[test]
    fn the_trace_root_binds_the_whole_trace() {
        let mut h = harness();
        let before = trace_root(&h.steps);
        h.steps[0].after[0] = h.steps[0].after[0].wrapping_add(1);
        assert_ne!(before, trace_root(&h.steps));
    }

    #[test]
    fn encode_decode_round_trips_a_step() {
        let h = harness();
        for step in &h.steps {
            let back = decode_step(&encode_step(step)).expect("decodes");
            assert_eq!(&back, step);
        }
    }

    #[test]
    fn a_claim_without_a_label_lane_is_rejected_not_panicked() {
        let h = harness();
        let p = params();
        let proof = prove(&h.steps, &h.transcript, h.steps.len());
        let mut claim = claim_of(&h, &p);
        claim.features = 0;
        assert!(
            verify(&proof, &claim).is_err(),
            "a zero chunk width must not panic"
        );
    }

    #[test]
    fn decode_rejects_a_truncated_leaf() {
        let h = harness();
        let bytes = encode_step(&h.steps[0]);
        assert!(decode_step(&bytes[..bytes.len() - 1]).is_err());
        assert!(decode_step(&bytes[..8]).is_err());
    }
}
/// The claim data a prover stores alongside the proof, so a verifier can reconstruct the
/// [`Claim`] without trusting the prover's arithmetic — only the blob's hash, which the chain
/// already committed to via the transcript.
///
/// `transcript` is not here: it is recomputed from the public inputs the chain already carries
/// (task, epoch, ctRoot, weight digests, node). The blob carries only what the chain does not:
/// the hyperparameters, the weight vectors, the loss, and the row count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimData {
    /// Hyperparameters, needed to re-run the update rule.
    pub params: SgdParams,
    /// Lane count, including the label lane.
    pub features: usize,
    /// Weights the epoch started from.
    pub prev_w: Vec<i64>,
    /// Weights the epoch ended with.
    pub next_w: Vec<i64>,
    /// Mean quantised loss, as committed in the trace digest.
    pub loss_mean_q: i128,
    /// Rows the epoch consumed.
    pub n_rows: u64,
}

/// Serialize a proof and its claim data into a self-contained blob.
///
/// Layout (all integers big-endian, matching [`encode_step`]):
/// ```text
/// version u8 (0x01)
/// proof: steps u32 | root [u8; 32] | openings_count u32
///   per opening: index u32 | leaf_len u32 | leaf [u8] | path_len u32 | path [u8; 32 * path_len]
/// claim: scale u32 | lr_q16 u32 | l2_q16 u32 | minibatch u32
///        | features u32
///        | prev_w_len u32 | prev_w [i64; prev_w_len]
///        | next_w_len u32 | next_w [i64; next_w_len]
///        | loss_mean_q i128 | n_rows u64
/// ```
///
/// The version byte lets a future format change reject old blobs rather than misparse them.
/// An encoding the prover picks for itself would be a consensus bug, so it is fixed here.
#[must_use]
pub fn encode_proof_blob(proof: &Proof, claim: &ClaimData) -> Vec<u8> {
    let mut buf = Vec::with_capacity(estimate_blob_size(proof, claim));
    buf.push(0x01);
    buf.extend_from_slice(&proof.steps.to_be_bytes());
    buf.extend_from_slice(&proof.root);
    buf.extend_from_slice(&(proof.openings.len() as u32).to_be_bytes());
    for opening in &proof.openings {
        buf.extend_from_slice(&opening.index.to_be_bytes());
        buf.extend_from_slice(&(opening.leaf.len() as u32).to_be_bytes());
        buf.extend_from_slice(&opening.leaf);
        buf.extend_from_slice(&(opening.path.len() as u32).to_be_bytes());
        for sibling in &opening.path {
            buf.extend_from_slice(sibling);
        }
    }
    buf.extend_from_slice(&claim.params.scale.to_be_bytes());
    buf.extend_from_slice(&claim.params.lr_q16.to_be_bytes());
    buf.extend_from_slice(&claim.params.l2_q16.to_be_bytes());
    buf.extend_from_slice(&(claim.params.minibatch as u32).to_be_bytes());
    buf.extend_from_slice(&(claim.features as u32).to_be_bytes());
    buf.extend_from_slice(&(claim.prev_w.len() as u32).to_be_bytes());
    for v in &claim.prev_w {
        buf.extend_from_slice(&v.to_be_bytes());
    }
    buf.extend_from_slice(&(claim.next_w.len() as u32).to_be_bytes());
    for v in &claim.next_w {
        buf.extend_from_slice(&v.to_be_bytes());
    }
    buf.extend_from_slice(&claim.loss_mean_q.to_be_bytes());
    buf.extend_from_slice(&claim.n_rows.to_be_bytes());
    buf
}

/// Inverse of [`encode_proof_blob`]. Performs no arithmetic, only bounds-checked reading.
pub fn decode_proof_blob(bytes: &[u8]) -> Result<(Proof, ClaimData)> {
    let malformed = |reason: &'static str| CoreError::Malformed {
        offset: 0,
        reason: reason.to_string(),
    };
    if bytes.is_empty() {
        return Err(malformed("empty proof blob"));
    }
    let version = bytes[0];
    if version != 0x01 {
        return Err(malformed("unsupported proof blob version"));
    }
    let mut at = 1usize;
    if at + 4 > bytes.len() {
        return Err(malformed("truncated proof steps"));
    }
    let steps = u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    at += 4;
    if at + 32 > bytes.len() {
        return Err(malformed("truncated proof root"));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[at..at + 32]);
    at += 32;
    if at + 4 > bytes.len() {
        return Err(malformed("truncated openings count"));
    }
    let openings_count =
        u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
    at += 4;
    let mut openings = Vec::with_capacity(openings_count);
    for _ in 0..openings_count {
        if at + 4 > bytes.len() {
            return Err(malformed("truncated opening index"));
        }
        let index = u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        at += 4;
        if at + 4 > bytes.len() {
            return Err(malformed("truncated opening leaf length"));
        }
        let leaf_len =
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
        at += 4;
        if at + leaf_len > bytes.len() {
            return Err(malformed("truncated opening leaf"));
        }
        let leaf = bytes[at..at + leaf_len].to_vec();
        at += leaf_len;
        if at + 4 > bytes.len() {
            return Err(malformed("truncated opening path length"));
        }
        let path_len =
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
        at += 4;
        if at + path_len * 32 > bytes.len() {
            return Err(malformed("truncated opening path"));
        }
        let mut path = Vec::with_capacity(path_len);
        for _ in 0..path_len {
            let mut sibling = [0u8; 32];
            sibling.copy_from_slice(&bytes[at..at + 32]);
            path.push(sibling);
            at += 32;
        }
        openings.push(Opening { index, leaf, path });
    }
    let proof = Proof {
        steps,
        root,
        openings,
    };
    if at + 16 > bytes.len() {
        return Err(malformed("truncated claim params"));
    }
    let scale = u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    at += 4;
    let lr_q16 = u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    at += 4;
    let l2_q16 = u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    at += 4;
    let minibatch =
        u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
    at += 4;
    if at + 4 > bytes.len() {
        return Err(malformed("truncated claim features"));
    }
    let features =
        u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
    at += 4;
    if at + 4 > bytes.len() {
        return Err(malformed("truncated prev_w length"));
    }
    let prev_w_len =
        u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
    at += 4;
    if at + prev_w_len * 8 > bytes.len() {
        return Err(malformed("truncated prev_w"));
    }
    let mut prev_w = Vec::with_capacity(prev_w_len);
    for _ in 0..prev_w_len {
        let v = i64::from_be_bytes([
            bytes[at],
            bytes[at + 1],
            bytes[at + 2],
            bytes[at + 3],
            bytes[at + 4],
            bytes[at + 5],
            bytes[at + 6],
            bytes[at + 7],
        ]);
        prev_w.push(v);
        at += 8;
    }
    if at + 4 > bytes.len() {
        return Err(malformed("truncated next_w length"));
    }
    let next_w_len =
        u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
    at += 4;
    if at + next_w_len * 8 > bytes.len() {
        return Err(malformed("truncated next_w"));
    }
    let mut next_w = Vec::with_capacity(next_w_len);
    for _ in 0..next_w_len {
        let v = i64::from_be_bytes([
            bytes[at],
            bytes[at + 1],
            bytes[at + 2],
            bytes[at + 3],
            bytes[at + 4],
            bytes[at + 5],
            bytes[at + 6],
            bytes[at + 7],
        ]);
        next_w.push(v);
        at += 8;
    }
    if at + 16 > bytes.len() {
        return Err(malformed("truncated loss_mean_q"));
    }
    let mut loss_bytes = [0u8; 16];
    loss_bytes.copy_from_slice(&bytes[at..at + 16]);
    let loss_mean_q = i128::from_be_bytes(loss_bytes);
    at += 16;
    if at + 8 > bytes.len() {
        return Err(malformed("truncated n_rows"));
    }
    let n_rows = u64::from_be_bytes([
        bytes[at],
        bytes[at + 1],
        bytes[at + 2],
        bytes[at + 3],
        bytes[at + 4],
        bytes[at + 5],
        bytes[at + 6],
        bytes[at + 7],
    ]);
    at += 8;
    if at != bytes.len() {
        return Err(malformed("trailing bytes in proof blob"));
    }
    let claim = ClaimData {
        params: SgdParams {
            scale,
            lr_q16,
            l2_q16,
            minibatch,
        },
        features,
        prev_w,
        next_w,
        loss_mean_q,
        n_rows,
    };
    Ok((proof, claim))
}

fn estimate_blob_size(proof: &Proof, claim: &ClaimData) -> usize {
    let openings_size: usize = proof
        .openings
        .iter()
        .map(|o| 4 + 4 + o.leaf.len() + 4 + o.path.len() * 32)
        .sum();
    1 + 4
        + 32
        + 4
        + openings_size
        + 16
        + 4
        + 4
        + claim.prev_w.len() * 8
        + 4
        + claim.next_w.len() * 8
        + 16
        + 8
}
