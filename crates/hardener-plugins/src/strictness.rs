//! How a configuration value is judged against a secure baseline, in the one
//! direction that makes the judgement mean anything.
//!
//! Three plugins ask the same two questions of their own directive tables. Is
//! the host's current value weaker than the target? And when a second candidate
//! is offered, by an operator's `config.toml` override or by the host itself,
//! which of the two is stricter? Asking the first with `!=` has no direction, so
//! a host stricter than the baseline reads as violating and the apply writes the
//! baseline over it. That shipped: nine PAM directives relaxed a 30-day password
//! expiry to 90 days and reported success.
//!
//! This module is the one definition those plugins share, so the rule cannot be
//! applied to part of a table and quietly left off the rest, which is how it
//! survived in nine of eleven PAM directives after being applied by name to the
//! other two.

use hardener_core::PluginConfig;

/// The direction in which one value is stricter than another.
///
/// **Every variant carries a direction, and that is the point.** PAM used to
/// have an `Exact`, and nine directives used it, which made any value other
/// than the baseline a violation including a stricter one. Removing the
/// variant rather than reassigning its members is what makes the no-loosen rule
/// structural: a directive added later cannot be given a comparison that has no
/// direction, because there is none to give it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Strictness {
    /// Smaller is stricter, and every value the setting accepts is meaningful
    /// (faillock `deny`, sshd `MaxAuthTries`).
    AtMost,
    /// Larger is stricter (pwquality `minlen`, pwhistory `remember`).
    AtLeast,
    /// Smaller is stricter **except zero**, which switches the setting off
    /// rather than tightening it.
    ///
    /// `maxrepeat = 0` disables the consecutive-character check outright and
    /// `ClientAliveInterval 0` stops sshd probing an idle client at all, so
    /// zero is the loosest value either setting has while being the smallest
    /// number it can hold. A plain [`Self::AtMost`] scores it compliant, which
    /// is a check switched off reading as a check satisfied.
    NonZeroAtMost,
    /// Smaller is stricter, but only a positive number is a working limit:
    /// zero and every negative number switch the setting off.
    ///
    /// `PASS_MAX_DAYS -1` is shadow's own spelling of "never expires"
    /// (login.defs(5): "-1 will be assumed (which disables the restriction)"),
    /// and faillock's `deny = 0` disables lockout outright, because
    /// `pam_faillock` locks only `if (opts->deny && failures >= opts->deny)`.
    /// A negative `deny` is no better: faillock reads it as an unsigned short,
    /// so it wraps to a very large number (`-1` becomes 65535, `-3` 65533).
    /// Under [`Self::AtMost`] every one of these scored
    /// as the strictest value its setting could hold, so a host with expiry or
    /// lockout switched off read as compliant, and an override of `-1` was
    /// written as a tightening.
    ///
    /// `PASS_MAX_DAYS 0` is not off but broken: it expires every password as
    /// soon as it is set. It ranks with the off values all the same, because
    /// no reading of it is a stricter policy an operator would want kept.
    PositiveAtMost,
    /// Zero is the strictest value, and a number is weaker the further it sits
    /// from zero on either side.
    ///
    /// For libpwquality's character-class credits under a password policy that
    /// forbids composition rules. A positive credit lets a password that
    /// contains the class be shorter than `minlen` (libpwquality subtracts it
    /// from the minimum), and a negative one demands the class, which is the
    /// composition rule itself. Zero does neither, so it is the one value such
    /// a policy accepts. This is still a direction rather than an equality:
    /// nothing is stricter than zero, so a clamp can never overwrite a stricter
    /// value with it, which is the property the missing `Exact` protects.
    ClosestToZero,
    /// Zero and every negative number switch the check off, which is the
    /// strictest value under a policy that wants it off, and every positive
    /// number imposes it, equally.
    ///
    /// For libpwquality's `minclass` and `maxclassrepeat` under a password
    /// policy that forbids composition rules. libpwquality stores a negative
    /// value as given and tests only `max_class_repeat > 0` and
    /// `numclass(new) < min_class` (check.c), so `-1` refuses nothing, exactly
    /// as `0` does. [`Self::ClosestToZero`] would report it as a value to
    /// rewrite, failing every control the finding carries for a setting that
    /// already does what the policy asks. Positive values are not ranked
    /// against each other because the two options run in opposite directions
    /// (a larger `minclass` demands more, a larger `maxclassrepeat` allows
    /// more) and none of them is met anyway.
    OffAtOrBelowZero,
    /// Larger is stricter, and a negative number means unlimited, which is
    /// larger than any number.
    ///
    /// For `PASS_MAX_DAYS` under a password policy that forbids forced periodic
    /// change, where the quantity judged is how long a password may live.
    /// login.defs(5) defines `-1` as the value that "disables the restriction",
    /// so it satisfies any target, while `0`, which expires a password as soon
    /// as it is set, is the weakest value there is.
    AtLeastOrUnlimited,
    /// The value space is a closed set whose strictness neither the number nor
    /// the alphabet carries, so it is listed here explicitly, **weakest first**.
    ///
    /// `net.ipv4.conf.all.rp_filter` is the clearest case: `0` is off, `1` is
    /// strict mode and `2` is loose mode, so strictness runs 1, then 2, then 0.
    /// [`Self::AtLeast`] scores loose-mode `2` compliant against a target of
    /// `1`, and [`Self::AtMost`] scores off compliant. Both are wrong, and
    /// neither is wrong in a way the integer could reveal. `PermitRootLogin` is
    /// the same shape in words.
    ///
    /// Each entry is a group of spellings of **one** strictness, so a legacy
    /// synonym does not read as a weaker setting than the name that replaced
    /// it. The first spelling in a group is the one this tool writes. Matching
    /// is case-insensitive, because sshd compares directive values with
    /// `strcasecmp` and a host spelling it `No` means `no`.
    Ranked(&'static [&'static [&'static str]]),
}

impl Strictness {
    /// The stricter of `baseline` and `candidate`, spelled the way this tool
    /// writes it.
    ///
    /// Callers ask this one question twice. An operator's directive override is
    /// clamped against the plugin's baseline so a per-host setting can only
    /// tighten; apply then clamps that result against the value the host
    /// already holds, so a write can only tighten too. Those two together are
    /// the whole of the no-loosen rule, and asking them through one definition
    /// is why they cannot drift apart.
    ///
    /// A candidate this comparison cannot place loses, so an override that is
    /// a typo leaves the plugin's own secure value standing rather than
    /// relaxing the target.
    pub fn clamp_target(self, baseline: &str, candidate: Option<&str>) -> String {
        let (baseline_score, baseline_spelling) = self
            .place(baseline)
            .expect("a plugin's own baseline must be a value its own comparison can place");
        match candidate.and_then(|value| self.place(value)) {
            Some((score, spelling)) if score > baseline_score => spelling,
            _ => baseline_spelling,
        }
    }

    /// The plugin's own `baseline` for `key`, tightened by the operator's
    /// directive override where the config sets one that tightens it.
    ///
    /// Every plugin resolves its target through here, in scan, in apply and in
    /// validate, so a preview cannot judge a host by a rule the apply it
    /// previews does not apply, and an override cannot mean "tighten only" in
    /// one plugin and "set to whatever I said" in another. Deviating from the
    /// baseline in the loosening direction is what the exceptions mechanism is
    /// for, and an exception is labelled in the report where an override is
    /// silent.
    pub fn resolved_target(self, config: &PluginConfig, key: &str, baseline: &str) -> String {
        // With no override this resolves to the baseline itself, which ties
        // with the baseline and leaves it standing, so the absent case needs no
        // separate spelling.
        self.clamp_target(baseline, Some(config.resolve_str(key, baseline)))
    }

    /// True when `current` is weaker than `target`, which is the resolved and
    /// already-clamped target rather than the raw baseline.
    ///
    /// Unset counts as violating, and so does a value this comparison cannot
    /// place: an unrecognised value is not evidence of compliance, and scoring
    /// it compliant is how a check that could not run comes to look like a
    /// check that passed.
    pub fn violated_by(self, target: &str, current: Option<&str>) -> bool {
        let target_score = self
            .place(target)
            .expect("a clamped target is always a value its own comparison can place")
            .0;
        current
            .and_then(|value| self.place(value))
            .is_none_or(|(score, _)| score < target_score)
    }

    /// True when `value` is strictly stricter than `other` on this scale.
    ///
    /// For describing a write rather than deciding one: "would writing
    /// `other` over `value` loosen it?" A value either side that this
    /// comparison cannot place answers false, because it is no evidence that
    /// the write loosens anything, and unlike [`Self::violated_by`] this never
    /// treats its first argument as a target that must place.
    pub fn is_stricter(self, value: &str, other: &str) -> bool {
        match (self.place(value), self.place(other)) {
            (Some((value_score, _)), Some((other_score, _))) => value_score > other_score,
            _ => false,
        }
    }

    /// How strict `value` is on this comparison's scale, higher being stricter.
    /// `None`, which orders below every score, is a value it cannot place.
    pub fn score(self, value: &str) -> Option<i64> {
        self.place(value).map(|(score, _)| score)
    }

    /// Where `value` sits on this comparison's strictness scale, **higher being
    /// stricter**, together with the spelling this tool writes for it.
    ///
    /// Collapsing the directions onto one scale is what lets the two public
    /// questions above have a single body each, so neither can implement one
    /// direction and forget another. The spelling travels with the score
    /// because a clamp returns a value the caller writes to a file: `03` and
    /// `3` place identically and must both be written `3`.
    ///
    /// `None` means this comparison cannot place that value at all, which is a
    /// deliberately different answer from "placed, and weak".
    fn place(self, value: &str) -> Option<(i64, String)> {
        match self {
            Self::Ranked(order) => order
                .iter()
                .position(|group| {
                    group
                        .iter()
                        .any(|spelling| spelling.eq_ignore_ascii_case(value))
                })
                .map(|index| (index as i64, order[index][0].to_string())),
            Self::AtLeast => value.parse::<i64>().ok().map(|n| (n, n.to_string())),
            // Negated so that a smaller number sorts stricter on the shared
            // scale. Saturating because negating `i64::MIN` overflows, and a
            // configuration file is free to contain it.
            Self::AtMost => value
                .parse::<i64>()
                .ok()
                .map(|n| (n.saturating_neg(), n.to_string())),
            // Zero is the weakest value the scale has, however small a number
            // it is, so it can never win a clamp and is never compliant.
            Self::NonZeroAtMost => value.parse::<i64>().ok().map(|n| match n {
                0 => (i64::MIN, n.to_string()),
                n => (n.saturating_neg(), n.to_string()),
            }),
            // The same floor as above, widened to every value that is not a
            // working limit.
            Self::PositiveAtMost => value.parse::<i64>().ok().map(|n| match n {
                n if n <= 0 => (i64::MIN, n.to_string()),
                n => (n.saturating_neg(), n.to_string()),
            }),
            // The distance from zero, negated so that nearer sorts stricter.
            // Saturating for the same reason as above.
            Self::ClosestToZero => value
                .parse::<i64>()
                .ok()
                .map(|n| (n.saturating_abs().saturating_neg(), n.to_string())),
            // Off ties with off whatever its spelling, so a host's `-1` is
            // never a violation, and a clamp, which settles a tie on the
            // baseline, writes it in this tool's spelling, `0`.
            Self::OffAtOrBelowZero => value.parse::<i64>().ok().map(|n| match n {
                n if n <= 0 => (0, n.to_string()),
                n => (-1, n.to_string()),
            }),
            Self::AtLeastOrUnlimited => value.parse::<i64>().ok().map(|n| match n {
                n if n < 0 => (i64::MAX, n.to_string()),
                n => (n, n.to_string()),
            }),
        }
    }
}

#[cfg(test)]
mod tests;
