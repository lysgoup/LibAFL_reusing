//! The minimizer's non-favored skip, relaxed as the favored pools retire.
//!
//! [`libafl::schedulers::MinimizerScheduler`] drops a non-favored draw with a
//! fixed 95% probability. On a saturated corpus the favored entries are the
//! ones the reusing stage drains first, so selection keeps paying that 95%
//! toward entries whose pool is already spent while seeds with values left
//! sit behind the filter.
//!
//! [`ReusingMinimizerScheduler`] wraps the stock scheduler and changes only
//! that probability. Each call to [`Scheduler::next`] runs the same greedy
//! cull the stock scheduler runs -- marking the current top-rated winners
//! favored -- and, in the same single pass, counts how many of this round's
//! winners still have pool values left ([`ReusingRemaining`]; an unvisited
//! seed counts as full, a campaign find as empty, as in `crate::weight`).
//! The skip probability is then
//!
//! ```text
//! live_ratio = live winners / winners
//! skip       = SKIP_MIN + (SKIP_MAX - SKIP_MIN) * live_ratio
//! ```
//!
//! so with every favored pool untouched it is exactly the stock 0.95, and it
//! falls toward [`SKIP_NON_FAVORED_MIN`] -- zero, no filter at all -- as the
//! winners retire. Because the
//! ratio is measured on the winners of *this* round's cull, a favored set
//! that shifts (entries stealing edges, finds joining) is reflected on the
//! next call, with no counter to keep in sync and no pass the stock
//! scheduler does not already make.
//!
//! Once every seed's pool is spent ([`ReusingLiveness`], kept by the stage),
//! reusing is over for the campaign and the skip returns to the stock 0.95
//! for good, so the relaxation cannot keep diluting the baseline schedule
//! after it has nothing left to buy.

use std::collections::HashSet;

use libafl::{
    corpus::{Corpus, CorpusId},
    feedbacks::MapIndexesMetadata,
    inputs::UsesInput,
    observers::CanTrack,
    schedulers::{
        minimizer::{IsFavoredMetadata, TopRatedsMetadata},
        IndexesLenTimeMinimizerScheduler, Scheduler,
    },
    state::{HasCorpus, HasRand, UsesState},
    Error, HasMetadata,
};
use libafl_bolts::{rands::Rand, HasLen};
use serde::{Deserialize, Serialize};

use crate::{meta::FromSeed, weight::ReusingRemaining};

/// The stock skip probability, kept while every favored pool is live and
/// after reusing has ended globally.
pub const SKIP_NON_FAVORED_MAX: f64 = 0.95;

/// The floor the skip falls to when every current favored is retired: zero,
/// so the filter is fully lifted and selection is the weighted draw alone --
/// which still carries the favored and remaining-pool bonuses, so this is
/// "no veto", not "no preference".
pub const SKIP_NON_FAVORED_MIN: f64 = 0.0;

/// Campaign-wide pool liveness, kept by the reusing stage: `seeds_total` is
/// written once after the dry run, `seeds_exhausted` counts seeds whose
/// remaining share crossed to zero. Equal means reusing is over globally.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ReusingLiveness {
    /// Seeds the dry run loaded (`FromSeed` holders).
    pub seeds_total: u64,
    /// Seeds whose pool has nothing untried left (no-taint seeds included).
    pub seeds_exhausted: u64,
}

libafl_bolts::impl_serdeany!(ReusingLiveness);

/// [`IndexesLenTimeMinimizerScheduler`] with the relaxed skip. Construction
/// and every other behavior (`on_add` scoring, favored marking, the base
/// scheduler's draw) are the stock scheduler's own.
pub struct ReusingMinimizerScheduler<CS, O>
where
    CS: UsesState,
{
    inner: IndexesLenTimeMinimizerScheduler<CS, O>,
    /// Draws so far, for the periodic log line. Not persisted: a restarted
    /// process logs from zero again, and the line says so itself.
    nexts: u64,
}

impl<CS, O> UsesState for ReusingMinimizerScheduler<CS, O>
where
    CS: UsesState,
{
    type State = CS::State;
}

impl<CS, O> ReusingMinimizerScheduler<CS, O>
where
    CS: Scheduler,
    CS::State: HasCorpus + HasMetadata + HasRand,
    <CS::State as UsesInput>::Input: HasLen,
    O: CanTrack,
{
    /// Wraps `base` exactly as [`IndexesLenTimeMinimizerScheduler::new`] does.
    pub fn new(observer: &O, base: CS) -> Self {
        Self {
            inner: IndexesLenTimeMinimizerScheduler::new(observer, base),
            nexts: 0,
        }
    }

    /// The base (weighted) scheduler, for alias-table invalidation.
    pub fn base_mut(&mut self) -> &mut CS {
        self.inner.base_mut()
    }

    /// The stock greedy cull, plus the tally: marks this round's top-rated
    /// winners favored and returns `(winners, winners with pool left)`.
    fn cull_counting(&self, state: &CS::State) -> Result<(usize, usize), Error> {
        let Some(top_rated) = state.metadata_map().get::<TopRatedsMetadata>() else {
            return Ok((0, 0));
        };

        let mut acc = HashSet::new();
        let mut winners = 0usize;
        let mut live = 0usize;

        for (key, id) in &top_rated.map {
            if !acc.contains(key) {
                let mut entry = state.corpus().get(*id)?.borrow_mut();
                let meta = entry.metadata::<MapIndexesMetadata>()?;
                for elem in &meta.list {
                    acc.insert(*elem);
                }

                winners += 1;
                let frac = match entry.metadata::<ReusingRemaining>() {
                    Ok(meta) => meta.frac,
                    Err(_) => {
                        if entry.has_metadata::<FromSeed>() {
                            1.0
                        } else {
                            0.0
                        }
                    }
                };
                if frac > 0.0 {
                    live += 1;
                }

                entry.add_metadata(IsFavoredMetadata {});
            }
        }

        Ok((winners, live))
    }

    /// This round's skip probability; see the module docs.
    fn skip_prob(&self, state: &CS::State, winners: usize, live: usize) -> f64 {
        let reusing_over = state
            .metadata_map()
            .get::<ReusingLiveness>()
            .is_some_and(|l| l.seeds_total > 0 && l.seeds_exhausted >= l.seeds_total);
        if reusing_over || winners == 0 {
            return SKIP_NON_FAVORED_MAX;
        }
        let live_ratio = live as f64 / winners as f64;
        SKIP_NON_FAVORED_MIN + (SKIP_NON_FAVORED_MAX - SKIP_NON_FAVORED_MIN) * live_ratio
    }
}

impl<CS, O> Scheduler for ReusingMinimizerScheduler<CS, O>
where
    CS: Scheduler,
    CS::State: HasCorpus + HasMetadata + HasRand,
    <CS::State as UsesInput>::Input: HasLen,
    O: CanTrack,
{
    fn on_add(&mut self, state: &mut Self::State, id: CorpusId) -> Result<(), Error> {
        self.inner.on_add(state, id)
    }

    fn on_evaluation<OT>(
        &mut self,
        state: &mut Self::State,
        input: &<Self::State as libafl::inputs::UsesInput>::Input,
        observers: &OT,
    ) -> Result<(), Error>
    where
        OT: libafl::observers::ObserversTuple<Self::State>,
    {
        self.inner.on_evaluation(state, input, observers)
    }

    fn next(&mut self, state: &mut Self::State) -> Result<CorpusId, Error> {
        let (winners, live) = self.cull_counting(state)?;
        let skip = self.skip_prob(state, winners, live);

        // The relaxation's trajectory, for the post-hoc check that the
        // retired share really moved the selection; same logfile as the
        // stage's own counters.
        self.nexts += 1;
        if self.nexts % 1024 == 1 {
            let (exhausted, total) = state
                .metadata_map()
                .get::<ReusingLiveness>()
                .map_or((0, 0), |l| (l.seeds_exhausted, l.seeds_total));
            log::info!(
                "reusing_sched: nexts={} winners={} live={} skip={:.3} exhausted={}/{}",
                self.nexts,
                winners,
                live,
                skip,
                exhausted,
                total
            );
        }

        let mut id = self.inner.base_mut().next(state)?;
        while {
            !state
                .corpus()
                .get(id)?
                .borrow()
                .has_metadata::<IsFavoredMetadata>()
        } && state.rand_mut().coinflip(skip)
        {
            id = self.inner.base_mut().next(state)?;
        }
        Ok(id)
    }

    fn set_current_scheduled(
        &mut self,
        _state: &mut Self::State,
        _next_id: Option<CorpusId>,
    ) -> Result<(), Error> {
        // As in the stock minimizer: the base scheduler already did it
        // inside its own `next`.
        Ok(())
    }
}
