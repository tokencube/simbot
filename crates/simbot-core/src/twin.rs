//! `simbot-twin-drift/1`: compare one observed value against the twin's expected band.
//!
//! One rule for every place that compares a device with its digital twin (CLI, cloud, browser):
//! missing data stays `Unknown`, a timestamp too far in the future is `Unknown` (the clock is not
//! trusted), data older than the freshness window is `Stale`, and only then is the value checked.
//! Values are integers in the unit named by the caller (for example millivolts or milliseconds),
//! so the rule never compares against a constant placeholder.

/// Largest tolerated gap between an observation timestamp in the future and `now_ms`.
pub const TWIN_MAX_FUTURE_SKEW_MS: u64 = 60_000;

/// Result of one comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriftState {
    Matched,
    Drift,
    Unknown,
    Stale,
}

impl DriftState {
    /// Stable string used in JSON and vector tables.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::Drift => "drift",
            Self::Unknown => "unknown",
            Self::Stale => "stale",
        }
    }
}

/// Inclusive expected range, in the caller's integer unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Band {
    pub lo: i64,
    pub hi: i64,
}

/// One observed value with the UTC millisecond timestamp at which it was measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    pub value: i64,
    pub observed_ms: u64,
}

/// Compare `observed` against `expected` at `now_ms` with freshness window `fresh_ms`.
pub const fn compare_drift(
    expected: Option<Band>,
    observed: Option<Observation>,
    now_ms: u64,
    fresh_ms: u64,
) -> DriftState {
    let (band, obs) = match (expected, observed) {
        (Some(b), Some(o)) => (b, o),
        _ => return DriftState::Unknown,
    };
    if band.lo > band.hi {
        return DriftState::Unknown;
    }
    if obs.observed_ms > now_ms.saturating_add(TWIN_MAX_FUTURE_SKEW_MS) {
        return DriftState::Unknown;
    }
    if now_ms.saturating_sub(obs.observed_ms) > fresh_ms {
        return DriftState::Stale;
    }
    if obs.value >= band.lo && obs.value <= band.hi {
        DriftState::Matched
    } else {
        DriftState::Drift
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: Option<Band> = Some(Band {
        lo: 3_500,
        hi: 4_250,
    });

    #[test]
    fn missing_side_is_unknown_never_matched() {
        assert_eq!(
            compare_drift(
                None,
                Some(Observation {
                    value: 4_000,
                    observed_ms: 1_000
                }),
                1_000,
                10
            ),
            DriftState::Unknown
        );
        assert_eq!(compare_drift(B, None, 1_000, 10), DriftState::Unknown);
    }

    #[test]
    fn freshness_then_value() {
        let fresh = Observation {
            value: 4_000,
            observed_ms: 100_000,
        };
        assert_eq!(
            compare_drift(B, Some(fresh), 100_000, 30_000),
            DriftState::Matched
        );
        assert_eq!(
            compare_drift(B, Some(fresh), 130_000, 30_000),
            DriftState::Matched
        );
        assert_eq!(
            compare_drift(B, Some(fresh), 130_001, 30_000),
            DriftState::Stale
        );
        let low = Observation {
            value: 3_499,
            observed_ms: 100_000,
        };
        assert_eq!(
            compare_drift(B, Some(low), 100_000, 30_000),
            DriftState::Drift
        );
    }

    #[test]
    fn future_timestamp_and_inverted_band_are_unknown() {
        let future = Observation {
            value: 4_000,
            observed_ms: 200_001,
        };
        assert_eq!(
            compare_drift(B, Some(future), 140_000, 30_000),
            DriftState::Unknown
        );
        let inv = Some(Band { lo: 5, hi: 4 });
        assert_eq!(
            compare_drift(
                inv,
                Some(Observation {
                    value: 4,
                    observed_ms: 0
                }),
                0,
                1
            ),
            DriftState::Unknown
        );
    }
}
