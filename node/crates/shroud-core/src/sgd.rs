//! Deterministic fixed-point SGD for linear regression over quantised rows.
//!
//! Row convention: the first `features - 1` lanes are inputs, the last lane is the
//! label (`labelBits` on chain describes its width). The weight vector has `features`
//! lanes, the last being the bias — the weight on the constant 1.0 input, quantised
//! as `S`, so its gradient accumulator lives in the same S² domain as every other
//! lane and the shared update rule applies to it unchanged. All arithmetic is
//! checked `i128`; anything that does not fit is an error, never a wrap: two nodes
//! must compute the same digest, and wrapping would make that depend on build details.
//!
//! Update per minibatch of `m` rows, with `S = scale`, `Q = 2^16`:
//! `w -= (lr_q16 * Σ(err * x)) / (Q * S * m)`, then L2 once per epoch:
//! `w -= (l2_q16 * w) / Q`. Division truncates toward zero — deterministic on every
//! platform, which is the only property the dispute protocol needs from it.

use crate::{
    error::{CoreError, Result},
    fixed::clamp_i64,
};

/// Hyperparameters for one epoch. All three scales must be non-zero; the caller
/// (node engine assembly) enforces that before calling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SgdParams {
    /// Quantisation scale `S`.
    pub scale: u32,
    /// Learning rate in Q16.16.
    pub lr_q16: u32,
    /// L2 shrinkage in Q16.16 (0 disables).
    pub l2_q16: u32,
    /// Rows per gradient-accumulation batch.
    pub minibatch: usize,
}

/// One decoded shard view: `rows * features` quantised lanes, row-major.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShardView<'a> {
    /// Row count in this shard.
    pub rows: u32,
    /// `rows * features` quantised values, row-major.
    pub values: &'a [u64],
}

/// The epoch result the caller commits: updated weights, mean loss, row count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SgdOutput {
    /// Updated weight vector (`features` lanes, bias last).
    pub weights: Vec<i64>,
    /// Mean quantised squared error (`loss / n_rows`).
    pub loss_mean_q: i128,
    /// Total rows consumed.
    pub n_rows: u64,
}

/// One minibatch step: `w -= (lr_q16 * acc) / (2^16 * S * m)`, accumulators cleared.
///
/// The conversions clamp rather than wrap: a step that does not fit is reported by
/// the `i32` range check at the end of the epoch, never silently folded.
pub fn apply_update(w: &mut [i64], grad: &mut [i128], m: u64, lr_q16: u32, s: i128) -> Result<()> {
    let overflow = |stage: &'static str| CoreError::Overflow { stage };
    // The denominator is checked like everything else here, and a zero denominator (a zero
    // scale, or an empty batch) is an error rather than a division by zero.
    let denom = 65_536i128
        .checked_mul(s)
        .and_then(|d| d.checked_mul(i128::from(m)))
        .ok_or_else(|| overflow("update denominator"))?;
    if denom == 0 {
        return Err(overflow("update denominator"));
    }
    for (lane, acc) in w.iter_mut().zip(grad.iter_mut()) {
        // `lr_q16 * acc` is the one product that can leave `i128`: the accumulator holds a
        // sum of `err * x` over the batch and the learning rate multiplies it on top. The
        // loss check only bounds `err * err`, not `err * x`, so the product can exceed the
        // range on inputs the rest of the epoch accepted. A wrap here would make the update
        // depend on build details - exactly what this module exists to prevent - so it is
        // an error instead.
        let scaled = i128::from(lr_q16)
            .checked_mul(*acc)
            .ok_or_else(|| overflow("update"))?;
        let delta = scaled / denom;
        *lane = clamp_i64(
            i128::from(*lane)
                .checked_sub(delta)
                .ok_or_else(|| overflow("update"))?,
        );
        *acc = 0;
    }
    Ok(())
}

/// Fold one row into the accumulators and the running loss.
///
/// The only place the prediction and gradient arithmetic lives, so the engine that
/// builds a proof and the verifier that re-checks it cannot drift apart. A verifier
/// with a second copy of this loop would eventually disagree with the prover about a
/// rounding detail, and every honest re-execution would then look like a lie.
///
/// `row` is `features` quantised lanes: the first `features - 1` are inputs, the last
/// is the label. `grad.len()` fixes `features`; `w.len()` must equal it.
pub fn accumulate_row(
    w: &[i64],
    grad: &mut [i128],
    loss: &mut i128,
    row: &[u64],
    s: i128,
) -> Result<()> {
    let features = grad.len();
    let overflow = |stage: &'static str| CoreError::Overflow { stage };
    // Prediction in quantised units: Σ w·x / S + bias.
    let mut dot: i128 = 0;
    for (j, wj) in w.iter().enumerate().take(features - 1) {
        dot = dot
            .checked_add(
                i128::from(*wj)
                    .checked_mul(i128::from(row[j]))
                    .ok_or_else(|| overflow("dot product"))?,
            )
            .ok_or_else(|| overflow("dot product"))?;
    }
    let pred = dot / s + i128::from(w[features - 1]);
    let err = pred - i128::from(row[features - 1]);
    *loss = loss
        .checked_add(err.checked_mul(err).ok_or_else(|| overflow("loss"))?)
        .ok_or_else(|| overflow("loss"))?;
    for (j, gj) in grad.iter_mut().enumerate().take(features - 1) {
        *gj = (*gj)
            .checked_add(
                err.checked_mul(i128::from(row[j]))
                    .ok_or_else(|| overflow("gradient"))?,
            )
            .ok_or_else(|| overflow("gradient"))?;
    }
    // The bias is the weight on the constant input 1.0, quantised as `S`: its
    // accumulator lives in the same S² domain as every other lane, so the shared
    // update rule applies to it unchanged.
    grad[features - 1] = grad[features - 1]
        .checked_add(err.checked_mul(s).ok_or_else(|| overflow("gradient"))?)
        .ok_or_else(|| overflow("gradient"))?;
    Ok(())
}

/// Shrink every lane once, at the end of the epoch. Clamped into `i64`: the final `i32` range
/// check in the engine turns an out-of-lane result into an error, and `0` disables the step.
pub(crate) fn apply_l2(w: &mut [i64], l2_q16: u32) -> Result<()> {
    let overflow = |stage: &'static str| CoreError::Overflow { stage };
    for lane in w.iter_mut() {
        let shrink = i128::from(l2_q16)
            .checked_mul(i128::from(*lane))
            .ok_or_else(|| overflow("l2 shrinkage"))?
            / 65_536;
        *lane = clamp_i64(
            i128::from(*lane)
                .checked_sub(shrink)
                .ok_or_else(|| overflow("l2 shrinkage"))?,
        );
    }
    Ok(())
}

/// One [`apply_update`] call as the engine saw it: the weights it started from, the
/// rows that produced the accumulators, those accumulators, the running loss, and the
/// weights it ended with.
///
/// This is the unit a proof of compute opens. Every field follows from the fields
/// beside it under [`accumulate_row`] and [`apply_update`], so a verifier holding the
/// hyperparameters can check a step without trusting the prover's arithmetic — which
/// is the difference between a proof and a promise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceStep {
    /// Zero-based index of the update call.
    pub index: u32,
    /// Rows folded into this update: `params.minibatch`, less for a final partial batch.
    pub rows: u64,
    /// Weight vector at the start of the batch.
    pub before: Vec<i64>,
    /// Accumulators at the end of the batch, before the update zeroed them.
    pub grad: Vec<i128>,
    /// Squared-error sum of this batch's rows alone.
    pub loss_delta: i128,
    /// Running loss after this batch's rows were folded in.
    pub loss_running: i128,
    /// The batch's quantised lanes, row-major: `rows * features` values.
    pub values: Vec<u64>,
    /// Weight vector after the update and before any epoch-end L2.
    pub after: Vec<i64>,
}

/// Run one full epoch over already-decoded shards.
///
/// `features` includes the label lane (so `features >= 2`) and must match
/// `prev_w.len()`; an epoch with zero rows is a shape error, never a silent
/// no-op that would commit a digest of nothing.
pub fn run_epoch(
    params: &SgdParams,
    features: usize,
    prev_w: &[i64],
    shards: &[ShardView<'_>],
) -> Result<SgdOutput> {
    Ok(run_inner(params, features, prev_w, shards, false)?.0)
}

/// The same epoch as [`run_epoch`], additionally recording one [`TraceStep`] per update.
///
/// The output is identical to `run_epoch`'s by construction: both call [`run_inner`],
/// so tracing can never change what a node commits — only explain it.
pub fn run_epoch_traced(
    params: &SgdParams,
    features: usize,
    prev_w: &[i64],
    shards: &[ShardView<'_>],
) -> Result<(SgdOutput, Vec<TraceStep>)> {
    run_inner(params, features, prev_w, shards, true)
}

/// The epoch loop. `trace` only turns recording on and off; every arithmetic step, in
/// every order, is shared, which is what makes the two paths agree.
fn run_inner(
    params: &SgdParams,
    features: usize,
    prev_w: &[i64],
    shards: &[ShardView<'_>],
    trace: bool,
) -> Result<(SgdOutput, Vec<TraceStep>)> {
    let s = i128::from(params.scale);
    let mut w: Vec<i64> = prev_w.to_vec();
    let mut grad = vec![0i128; features];
    let mut in_batch: u64 = 0;
    let mut n_rows: u64 = 0;
    let mut loss: i128 = 0;
    let mut steps: Vec<TraceStep> = Vec::new();
    // The weights the next recorded step must start from, and the rows it consumed. `Vec::new`
    // allocates nothing, and both are only touched when tracing, so the untraced path keeps the
    // allocation profile it had before tracing existed.
    let mut batch_start: Vec<i64> = Vec::new();
    let mut batch: Vec<u64> = Vec::new();
    let mut loss_start: i128 = 0;

    for shard in shards {
        for r in 0..shard.rows as usize {
            let base = r * features;
            let row = &shard.values[base..base + features];
            if trace && in_batch == 0 {
                // A batch freezes `w` and the running loss at its first row: the weights only
                // move when the accumulators are applied, so this is the state the step starts
                // from, and nothing else in the epoch observes it.
                batch_start.clear();
                batch_start.extend_from_slice(&w);
                loss_start = loss;
            }
            accumulate_row(&w, &mut grad, &mut loss, row, s)?;
            if trace {
                batch.extend_from_slice(row);
            }
            in_batch += 1;
            n_rows += 1;
            if in_batch as usize >= params.minibatch {
                if trace {
                    record(
                        &mut steps,
                        params,
                        s,
                        &batch_start,
                        loss_start,
                        loss,
                        std::mem::take(&mut batch),
                        in_batch,
                        &mut w,
                        &mut grad,
                    )?;
                } else {
                    apply_update(&mut w, &mut grad, in_batch, params.lr_q16, s)?;
                }
                in_batch = 0;
            }
        }
    }
    if n_rows == 0 {
        return Err(CoreError::ShapeMismatch {
            got_rows: 0,
            got_cols: features,
            want_rows: 1,
            want_cols: features,
        });
    }
    if in_batch > 0 {
        if trace {
            record(
                &mut steps,
                params,
                s,
                &batch_start,
                loss_start,
                loss,
                std::mem::take(&mut batch),
                in_batch,
                &mut w,
                &mut grad,
            )?;
        } else {
            apply_update(&mut w, &mut grad, in_batch, params.lr_q16, s)?;
        }
    }
    if params.l2_q16 != 0 {
        apply_l2(&mut w, params.l2_q16)?;
    }
    let loss_mean = loss / i128::from(n_rows);
    Ok((
        SgdOutput {
            weights: w,
            loss_mean_q: loss_mean,
            n_rows,
        },
        steps,
    ))
}

/// Run one update and record it, keeping the traced and untraced paths in lockstep.
#[allow(clippy::too_many_arguments)] // arity is the step's bookkeeping, not an API
fn record(
    steps: &mut Vec<TraceStep>,
    params: &SgdParams,
    s: i128,
    batch_start: &[i64],
    loss_start: i128,
    loss_running: i128,
    values: Vec<u64>,
    rows: u64,
    w: &mut [i64],
    acc: &mut [i128],
) -> Result<()> {
    let before = batch_start.to_vec();
    let accumulators = acc.to_vec();
    apply_update(w, acc, rows, params.lr_q16, s)?;
    steps.push(TraceStep {
        index: steps.len() as u32,
        rows,
        before,
        grad: accumulators,
        loss_delta: loss_running - loss_start,
        loss_running,
        values,
        after: w.to_vec(),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> SgdParams {
        SgdParams {
            scale: 10_000,
            lr_q16: 327,
            l2_q16: 0,
            minibatch: 4,
        }
    }

    #[test]
    fn learns_downhill_on_a_toy_shard() {
        // y = 2x through the origin-ish: the bias absorbs the offset, the slope
        // must move toward 2.0 (20000 quantised) from a zero start.
        let values = vec![10_000u64, 20_000, 20_000, 40_000];
        let shards = [ShardView {
            rows: 2,
            values: &values,
        }];
        let out = run_epoch(&params(), 2, &[0, 0], &shards).unwrap();
        assert_eq!(out.n_rows, 2);
        assert!(out.weights[0] > 0, "slope must move positive");
    }

    #[test]
    fn a_step_that_does_not_fit_is_an_error_not_a_wrap() {
        // `lr_q16 * acc` is the product that can leave `i128`: the accumulator holds a sum of
        // `err * x` and the learning rate multiplies it on top. The loss check bounds `err *
        // err`, not `err * x`, so an accumulator that the epoch accepted can still overflow
        // here. A wrap would make the update depend on build details - the one thing this
        // module exists to prevent - so it is an error.
        let mut w = vec![0i64];
        let mut grad = vec![i128::MAX];
        let out = apply_update(&mut w, &mut grad, 1, u32::MAX, 10_000);
        assert!(
            matches!(out, Err(CoreError::Overflow { .. })),
            "an update that does not fit must be an error, got {out:?}"
        );
    }

    #[test]
    fn a_zero_scale_is_an_error_not_a_division_by_zero() {
        let mut w = vec![1i64];
        let mut grad = vec![1i128];
        let out = apply_update(&mut w, &mut grad, 1, 327, 0);
        assert!(
            matches!(out, Err(CoreError::Overflow { .. })),
            "a zero denominator must be an error, got {out:?}"
        );
    }

    #[test]
    fn empty_input_is_a_shape_error_not_a_silent_noop() {
        let out = run_epoch(&params(), 2, &[0, 0], &[]);
        assert!(matches!(
            out,
            Err(CoreError::ShapeMismatch { want_rows: 1, .. })
        ));
    }

    #[test]
    fn exploding_values_overflow_instead_of_wrapping() {
        let values = vec![u64::MAX / 2, u64::MAX / 2];
        let shards = [ShardView {
            rows: 1,
            values: &values,
        }];
        assert!(run_epoch(&params(), 2, &[i64::MAX / 2, 0], &shards).is_err());
    }
}
