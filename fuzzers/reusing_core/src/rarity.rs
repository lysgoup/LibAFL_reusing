//! Corpus-wide site rarity, for ordering a visit's range sets.
//!
//! Measured over scheduling-test (168 reusing-stage writes that opened a new
//! llvm-cov branch, 6 benchmarks): 86% landed on a range set whose rarest
//! site sits in the bottom quartile of its own seed's site-frequency
//! distribution, median at the 1st percentile. A site few seeds reach guards
//! code the corpus barely covers, so writes there are where the pool's wins
//! live -- but the stage used to visit sets in shape-sorted order, and on a
//! big corpus the budget runs out long before every set is ever tried, so the
//! order IS the selection.
//!
//! The counting pass reads every `.dtaint` in the scan directory once at
//! startup (cond records only, no tag tables) and keys each cmpid by how many
//! seeds carry it tainted. Rarity of a set is the minimum over its sites'
//! counts: the set is as rare as the rarest comparison that reads it.

use std::{collections::HashMap, fs, path::Path};

use crate::dtaint::{self, SiteKey};

/// cmpid -> how many of the scan's seeds have a tainted cond on it.
#[derive(Debug, Default)]
pub struct SiteFreq {
    freq: HashMap<u32, u32>,
    /// How many `.dtaint` files were counted (the denominator).
    pub dtaints: u32,
}

impl SiteFreq {
    /// Counts over every `.dtaint` in `dir`. A file that fails to read or
    /// parse is skipped: its absence undercounts every cmpid equally, which
    /// cannot reorder anything.
    #[must_use]
    pub fn load(dir: &Path) -> Self {
        let mut out = Self::default();

        let Ok(entries) = fs::read_dir(dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().map_or(true, |e| e != "dtaint") {
                continue;
            }
            let Ok(buf) = fs::read(&path) else { continue };
            let Ok(cmpids) = dtaint::tainted_cmpids(&buf) else {
                continue;
            };
            out.dtaints += 1;
            for cmpid in cmpids {
                *out.freq.entry(cmpid).or_insert(0) += 1;
            }
        }
        out
    }

    /// The set's rarity: its rarest site's seed count. A cmpid this counting
    /// never saw sorts LAST (u32::MAX), not first -- an uncounted site is a
    /// parse hiccup, not evidence of rarity.
    #[must_use]
    pub fn rarity_of(&self, sites: &[SiteKey]) -> u32 {
        sites
            .iter()
            .map(|s| self.freq.get(&s.cmpid).copied().unwrap_or(u32::MAX))
            .min()
            .unwrap_or(u32::MAX)
    }

    /// Distinct cmpids counted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.freq.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.freq.is_empty()
    }
}
