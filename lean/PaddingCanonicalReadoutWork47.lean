import PaddingReadoutWork47
import PaddingMergedSeparation47
import PaddingMergedComponentBound47
import PaddingAdaptiveResumeJoin47
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingCanonicalReadoutWork47

open PaddingIntervals PaddingOracleHistory PaddingSourceController
open PaddingSignedMultiReadout47 PaddingAdaptiveDomain47
open PaddingMergedSeparation47 PaddingMergedComponentBound47
open PaddingAdaptiveResumeJoin47
open PaddingAdaptiveCanonical47 PaddingReadoutWork47

theorem separated_lower_nodup (intervals : List Interval)
    (ordered : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (separated : SignedSeparated intervals) :
    (intervals.map Prod.fst).Nodup := by
  induction intervals with
  | nil => simp
  | cons head tail ih =>
      have parts := List.pairwise_cons.mp separated
      have headOrdered := ordered head (by simp)
      have tailOrdered : ∀ interval ∈ tail, interval.1 ≤ interval.2 := by
        intro interval member
        exact ordered interval (List.mem_cons_of_mem _ member)
      apply List.nodup_cons.mpr
      constructor
      · intro member
        obtain ⟨interval, inTail, equal⟩ := List.mem_map.mp member
        have before := parts.1 interval inTail
        omega
      · exact ih tailOrdered parts.2

/-- An adaptive canonical refinement has at most one component per integer
in the valid candidate-width interval. -/
theorem adaptive_components_le_width (b multiplier modulus : Int)
    (intervals : List Interval) (domain : IntervalDomain b intervals) :
    (adaptiveCanonicalRefine intervals multiplier modulus b).length ≤
      b.toNat := by
  have refinedDomain := adaptiveCanonicalRefine_domain b multiplier modulus
    intervals domain
  have ordered : ∀ interval ∈ adaptiveCanonicalRefine intervals multiplier modulus b,
      interval.1 ≤ interval.2 := by
    intro interval member
    exact (refinedDomain interval member).2.1
  have distinct := separated_lower_nodup
    (adaptiveCanonicalRefine intervals multiplier modulus b)
    ordered (adaptiveCanonicalRefine_separated intervals multiplier modulus b)
  exact interval_domain_count_le_width b _ refinedDomain distinct

/-- The inclusive signed interval becomes a half-open natural interval of
width no greater than the original block-width parameter. -/
theorem half_open_width_le (b : Int) (interval : Interval)
    (positiveB : 0 < b)
    (bounds : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧
      interval.2 < 3 * b) :
    (signedToHalfOpen interval).2 - (signedToHalfOpen interval).1 ≤
      b.toNat := by
  have lowerNonnegative : 0 ≤ interval.1 := by omega
  have stopNonnegative : 0 ≤ interval.2 + 1 := by omega
  have lowerCast := Int.toNat_of_nonneg lowerNonnegative
  have stopCast := Int.toNat_of_nonneg stopNonnegative
  have bCast := Int.toNat_of_nonneg (le_of_lt positiveB)
  simp only [signedToHalfOpen]
  omega

/-- The instrumented readout for the actual adaptive canonical refinement. -/
def canonicalReadoutWithEuclidCalls (intervals : List Interval)
    (multiplier modulus b : Int) : Option Nat × Nat :=
  readoutManyWithEuclidCalls 1 modulus.toNat 0 (modulus.toNat - 1)
    ((adaptiveCanonicalRefine intervals multiplier modulus b).map
      signedToHalfOpen)

theorem canonical_readout_with_calls_value (intervals : List Interval)
    (multiplier modulus b : Int) :
    (canonicalReadoutWithEuclidCalls intervals multiplier modulus b).1 =
      canonicalReadout intervals multiplier modulus b := by
  simp only [canonicalReadoutWithEuclidCalls, canonicalReadout, signedReadout,
    readout_many_euclid_calls_value]

/-- Input-only arithmetic readout bound after a single adaptive refinement.
It counts Euclidean remainder recursion calls, not big-integer bit operations
or the work of the earlier refinement/controller. -/
theorem canonical_readout_euclid_calls_bound
    (intervals : List Interval) (multiplier modulus b : Int) (bits : Nat)
    (positiveB : 0 < b) (domain : IntervalDomain b intervals)
    (widthFits : b.toNat ≤ 2 ^ bits) :
    (canonicalReadoutWithEuclidCalls intervals multiplier modulus b).2 ≤
      4 * (2 * Nat.log 2 modulus.toNat + 1) *
        (2 * b.toNat + bits + 1) := by
  let refined := adaptiveCanonicalRefine intervals multiplier modulus b
  have refinedDomain : IntervalDomain b refined :=
    adaptiveCanonicalRefine_domain b multiplier modulus intervals domain
  have components : refined.length ≤ b.toNat :=
    adaptive_components_le_width b multiplier modulus intervals domain
  have mappedWidth : ∀ component ∈ refined.map signedToHalfOpen,
      component.2 - component.1 ≤ 2 ^ bits := by
    intro component member
    obtain ⟨interval, inRefined, rfl⟩ := List.mem_map.mp member
    exact (half_open_width_le b interval positiveB
      (refinedDomain interval inRefined)).trans widthFits
  have counted := readout_many_euclid_calls_bound
    1 modulus.toNat 0 (modulus.toNat - 1) bits
    (refined.map signedToHalfOpen) mappedWidth
  have fewer : 2 * (refined.map signedToHalfOpen).length + bits + 1 ≤
      2 * b.toNat + bits + 1 := by
    simp only [List.length_map]
    omega
  have scaled := Nat.mul_le_mul_left
    (4 * (2 * Nat.log 2 modulus.toNat + 1)) fewer
  exact counted.trans scaled

theorem byte_width_pow (bytes : Nat) :
    (Int.ofNat (256 ^ bytes)).toNat = 2 ^ (8 * bytes) := by
  have base : (256 : Nat) = 2 ^ 8 := by decide
  calc
    (Int.ofNat (256 ^ bytes)).toNat = 256 ^ bytes := by rfl
    _ = (2 ^ 8) ^ bytes := by rw [base]
    _ = 2 ^ (8 * bytes) := by rw [pow_mul]

/-- The preceding readout bound with the width exponent fixed by the
byte count. The component factor remains the valid candidate width. -/
theorem canonical_readout_byte_width_bound
    (intervals : List Interval) (multiplier modulus : Int) (bytes : Nat)
    (domain : IntervalDomain (Int.ofNat (256 ^ bytes)) intervals) :
    (canonicalReadoutWithEuclidCalls intervals multiplier modulus
      (Int.ofNat (256 ^ bytes))).2 ≤
      4 * (2 * Nat.log 2 modulus.toNat + 1) *
        (2 * 256 ^ bytes + 8 * bytes + 1) := by
  have positive : 0 < Int.ofNat (256 ^ bytes) := by
    have natural : 0 < (256 : Nat) ^ bytes :=
      Nat.pow_pos (by decide : 0 < 256)
    exact Int.natCast_pos.mpr natural
  have fits : (Int.ofNat (256 ^ bytes)).toNat ≤ 2 ^ (8 * bytes) := by
    rw [byte_width_pow]
  have bound := canonical_readout_euclid_calls_bound intervals multiplier
    modulus (Int.ofNat (256 ^ bytes)) (8 * bytes) positive domain fits
  simpa only [show (Int.ofNat (256 ^ bytes)).toNat = 256 ^ bytes by rfl]
    using bound

/-- A completed controller run preserves the interval domain needed by the
post-run readout bound, regardless of its Boolean response sequence. -/
theorem run_final_readout_byte_width_bound
    (oracle : Int → Bool) (modulus multiplier : Int)
    (bytes fuel : Nat) (state : PaddingOracleSourceTrace.State)
    (domain : StateDomain (Int.ofNat (256 ^ bytes)) state) :
    (canonicalReadoutWithEuclidCalls
      (run oracle modulus (Int.ofNat (256 ^ bytes)) state fuel).state.intervals
      multiplier modulus (Int.ofNat (256 ^ bytes))).2 ≤
        4 * (2 * Nat.log 2 modulus.toNat + 1) *
          (2 * 256 ^ bytes + 8 * bytes + 1) := by
  have execution :=
    (run_spec oracle modulus (Int.ofNat (256 ^ bytes)) state fuel).1
  have finalDomain :=
    (source_execution_domain (fun value => oracle value = true)
      modulus (Int.ofNat (256 ^ bytes))
      (run oracle modulus (Int.ofNat (256 ^ bytes)) state fuel).state
      state (run oracle modulus (Int.ofNat (256 ^ bytes)) state fuel).steps
      domain execution).1
  exact canonical_readout_byte_width_bound _ multiplier modulus bytes finalDomain

end Cryptopals.PaddingCanonicalReadoutWork47
