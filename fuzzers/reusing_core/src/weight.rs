//! Selection weight with a remaining-pool bonus.
//!
//! The scheduler keeps repeating favored / high-weight entries, and on a
//! saturated corpus those are exactly the seeds whose reusing pool retires
//! first: selection keeps landing on seeds the stage has nothing left for.
//!
//! This score is the plain AFL++ corpus weight times
//! `1 + REUSING_WEIGHT_BETA * remaining`, where `remaining` is the share of
//! the seed's pool values not yet tried. A bonus, never a penalty: a retired
//! seed keeps its full AFL++ weight (factor 1) and every other stage's view
//! of it, so havoc scheduling has the baseline as its floor. The bonus decays
//! with consumption and vanishes when the pool does, so the distribution
//! returns to the baseline by itself once reusing is spent. With every pool
//! full, total weight grows at most `1 + REUSING_WEIGHT_BETA`-fold, which
//! bounds how much a retired entry can be diluted.
//!
//! `remaining` is read from [`ReusingRemaining`], written by the reusing
//! stage from the live-set walk it does anyway. An entry it never visited
//! has no metadata: a seed (`FromSeed`) counts as full until the first visit
//! corrects it -- optimistic, self-correcting on first selection -- and a
//! campaign find counts as empty, since only scanned seeds have a pool.
//!
//! One thing the scheduler will not do by itself: the alias table caching
//! these weights rebuilds only on corpus adds, and on a saturated corpus
//! those are rare. The fuzzer's loop calls `invalidate_alias_table()` every
//! [`REUSING_WEIGHT_REFRESH`] schedulings to re-read the drifted weights.

use core::marker::PhantomData;

use libafl::{
    corpus::Testcase,
    schedulers::{testcase_score::CorpusWeightTestcaseScore, TestcaseScore, WeightedScheduler},
    state::HasCorpus,
    Error, HasMetadata,
};
use libafl_bolts::impl_serdeany;
use serde::{Deserialize, Serialize};

use crate::meta::FromSeed;

/// Bonus scale: a full-pool seed weighs `1 + REUSING_WEIGHT_BETA` times its
/// AFL++ weight, a retired one exactly its AFL++ weight.
pub const REUSING_WEIGHT_BETA: f64 = 2.0;

/// Schedulings between alias-table rebuilds in the fuzzer's loop. A rebuild
/// is one weight computation per corpus entry; one scheduling is a whole
/// stage pass over an entry, so the rebuild is noise at this cadence.
pub const REUSING_WEIGHT_REFRESH: usize = 4096;

/// Share of this testcase's pool values not yet tried, 0.0..=1.0. Written by
/// the reusing stage after every visit (and on retire / no-taint), read by
/// [`ReusingWeightTestcaseScore`].
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ReusingRemaining {
    /// `untried values / all values` over the seed's usable range sets.
    pub frac: f64,
}

impl_serdeany!(ReusingRemaining);

/// [`CorpusWeightTestcaseScore`] times the remaining-pool bonus.
#[derive(Debug, Clone)]
pub struct ReusingWeightTestcaseScore<S> {
    phantom: PhantomData<S>,
}

impl<S> TestcaseScore<S> for ReusingWeightTestcaseScore<S>
where
    S: HasCorpus + HasMetadata,
{
    fn compute(state: &S, entry: &mut Testcase<S::Input>) -> Result<f64, Error> {
        let base = CorpusWeightTestcaseScore::compute(state, entry)?;
        let frac = match entry.metadata::<ReusingRemaining>() {
            Ok(meta) => meta.frac,
            // Never visited: a seed is full until proven otherwise, a find
            // has no pool at all.
            Err(_) => {
                if entry.has_metadata::<FromSeed>() {
                    1.0
                } else {
                    0.0
                }
            }
        };
        Ok(base * (1.0 + REUSING_WEIGHT_BETA * frac))
    }
}

/// [`WeightedScheduler`] drawing by [`ReusingWeightTestcaseScore`]: drop-in
/// for `StdWeightedScheduler`, same construction.
pub type ReusingWeightedScheduler<C, O, S> =
    WeightedScheduler<C, ReusingWeightTestcaseScore<S>, O, S>;
