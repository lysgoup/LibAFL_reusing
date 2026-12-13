//! Reusing: replay the values a taint scan already proved interesting.
//!
//! A scan (Reusing_scanner's `taint_scan`) runs over the seed corpus once,
//! before the campaign, and writes three things next to each other:
//!
//! * `value_pool.dict`    -- values that opened a branch during the scan,
//!                           grouped by the shape of the input bytes they
//!                           were read from
//! * `unsolved_condition` -- comparison sites the scan never saw go both ways
//! * `<seed>.dtaint`      -- per seed: which input byte ranges each site read
//!
//! This crate reads all three and turns them into a [`Stage`](libafl::stages::Stage):
//! for a testcase that has taint data, overwrite one of its tainted ranges
//! with a pool value of the same shape, run it, put the bytes back, repeat.
//!
//! Nothing here depends on how the target is executed, so the same stage
//! serves a forkserver fuzzer and an in-process one.
//!
//! Ported from AFLplusplus_reusing's `src/afl-fuzz-reusing.c`.

pub mod dtaint;
pub mod energy;
pub mod meta;
pub mod origin;
pub mod pool;
pub mod rarity;
pub mod stage;

pub use energy::ReusingEnergyStage;
pub use meta::{FromSeed, ReusingCursors};
pub use origin::{Origin, OriginFeedback, OriginMutator, StageLabel};
pub use pool::ReusingPool;
pub use stage::{Ablation, ReusingStage};

/// How many pool values one range set gets before the stage moves to the next.
///
/// Small on purpose: an nm seed can carry a thousand range sets over half a
/// million pool values, so no visit can ever work through one input. The
/// choice is between a few values at many sites and many values at a few, and
/// the first values a site gets are the ones its pool entry was derived for.
pub const TRIES_PER_RANGE_SET: usize = 3;

/// How many pool values a range set gets in a row, rarest set first, before
/// the visit moves on; the budget ([`TRIES_PER_RANGE_SET`] per live set) is
/// unchanged, only how it is split. Simulated over scheduling-test's
/// branch-opening writes (their bucket depth is 15-28% in, median 84-260
/// values; a winning set ranks 3rd-9th by rarity in its seed), 32 cut the
/// visits needed to reach the winning value on every benchmark checked
/// (freetype2 median 29 -> 5, libxslt 87 -> 9, libpcap 8 -> 4); 128 and up
/// sank the budget into the one or two rarest sets and was slower on the
/// small benchmarks.
pub const RARE_DEPTH: usize = 32;

/// Extra values a set gets, in the same visit, each time one of its tries
/// adds a corpus entry: a site comparing against a keyword table opens a
/// different branch per keyword (freetype2's tar pax_attribute set opened
/// three branches with entries 83, 84, 85). 32 covers the 90th percentile of
/// the gap between consecutive successes in one set on freetype2 (31).
pub const RARE_EXTEND: usize = 32;

/// Floor and ceiling on a single visit's execution budget.
///
/// The floor keeps a visit worthwhile for an input whose taint covers only a
/// handful of ranges; the ceiling stops one unusually heavy input from holding
/// the stage while every other entry waits. Whatever a visit does not get
/// through is picked up by the next one.
pub const MIN_EXEC: usize = 256;
/// See [`MIN_EXEC`].
pub const MAX_EXEC: usize = 8192;

/// Restarts the stage takes on one testcase before it gives that testcase up
/// for good, the cap LibAFL's own stages put on a restart loop.
///
/// The cursors survive a restart but a visit's spent count does not, so a
/// restarted visit gets a fresh budget. On a slow input whose tries time out
/// more often than a visit can finish, that never ends: libxml2's 40 KB
/// `<a>`-nested seed runs 0.45 s an execution, its new-scan taint (1.4 MB,
/// 17x the old scan's) lifts the budget to the ceiling, about an hour of
/// executions, and a timeout restarted the process every ~15 min, so two of
/// three trials sat on that one seed from hour 6 on.
pub const MAX_RESTARTS: usize = 3;

/// Energy multiplier for an entry this campaign found itself.
///
/// Reusing saturates early (measured on objdump: 88% of its 24 h coverage gain
/// landed in the first 8 h), so the rest of the campaign is better spent on
/// the new ground it turned up.
pub const NEW_ENERGY_MULT: usize = 8;

/// Energy divisor for a seed, the other side of the same trade.
pub const SEED_ENERGY_DIV: usize = 2;

/// Segments per pool entry, bounding a `value_pool.dict` line together with
/// [`MAX_SEG_LEN`]: a wider group is a malformed line, and a range set wider
/// than this is skipped rather than looked up.
pub const MAX_SEGS_PER_ENTRY: usize = 64;

/// Longest single segment a pool entry may carry. A line claiming more is
/// treated as malformed rather than decoded.
pub const MAX_SEG_LEN: usize = 4096;
