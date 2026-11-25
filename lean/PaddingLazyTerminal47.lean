import PaddingManyWindowBisection47
import PaddingMergedSignedReadout47

set_option autoImplicit false

namespace Cryptopals.PaddingLazyTerminal47

open PaddingIntervals PaddingOracleHistory PaddingWindowRefine47
open PaddingMultiWindowCount47 PaddingSignedMultiReadout47
open PaddingManyWindowBisection47

/-- Count over the input union describes exactly the natural candidates in
the eager merged refinement, without constructing its quotient proposals. -/
theorem lazy_refinement_mem_iff (intervals : List Interval)
    (multiplier modulus lower upper candidate : Nat)
    (domain : SignedDomain intervals) (positiveMultiplier : 0 < multiplier)
    (positiveModulus : 0 < modulus) (upperBelow : upper < modulus) :
    candidate ∈ hitUnion multiplier modulus lower upper
      (intervals.map signedToHalfOpen) ↔
      ContainsAny (windowRefine intervals (multiplier : Int) (modulus : Int)
        (lower : Int) (upper : Int)) (candidate : Int) := by
  rw [signed_list_hits_int_iff intervals candidate multiplier modulus lower upper
    domain]
  exact (windowRefine_residue_iff intervals (multiplier : Int) (modulus : Int)
    (lower : Int) (upper : Int) (candidate : Int)
    (by omega) (by omega) (by omega) (by omega) (by omega)).symm

/-- If the direct readout succeeds, the eager refinement has exactly that
natural candidate. -/
theorem lazy_terminal_sound (intervals : List Interval)
    (multiplier modulus lower upper candidate : Nat)
    (domain : SignedDomain intervals) (separated : SignedSeparated intervals)
    (positiveMultiplier : 0 < multiplier) (positiveModulus : 0 < modulus)
    (windowOrdered : lower ≤ upper) (upperBelow : upper < modulus)
    (returned : signedReadout intervals multiplier modulus lower upper =
      some candidate) :
    ContainsAny (windowRefine intervals (multiplier : Int) (modulus : Int)
      (lower : Int) (upper : Int)) (candidate : Int) ∧
      ∀ rival : Nat,
        ContainsAny (windowRefine intervals (multiplier : Int) (modulus : Int)
          (lower : Int) (upper : Int)) (rival : Int) → rival = candidate := by
  have result := signed_readout_sound intervals multiplier modulus lower upper
    candidate positiveModulus windowOrdered upperBelow domain separated returned
  have candidateMember : candidate ∈ hitUnion multiplier modulus lower upper
      (intervals.map signedToHalfOpen) :=
    (signed_list_hits_int_iff intervals candidate multiplier modulus lower upper
      domain).mpr ⟨result.1, result.2.1, result.2.2.1⟩
  obtain ⟨sole, singleton⟩ := Finset.card_eq_one.mp result.2.2.2
  have candidateEqual : candidate = sole := by
    rw [singleton] at candidateMember
    simpa only [Finset.mem_singleton] using candidateMember
  constructor
  · exact (lazy_refinement_mem_iff intervals multiplier modulus lower upper
      candidate domain positiveMultiplier positiveModulus upperBelow).mp candidateMember
  · intro rival rivalInside
    have rivalMember := (lazy_refinement_mem_iff intervals multiplier modulus
      lower upper rival domain positiveMultiplier positiveModulus upperBelow).mpr
      rivalInside
    rw [singleton] at rivalMember
    have rivalEqual : rival = sole := by
      simpa only [Finset.mem_singleton] using rivalMember
    omega

/-- If the eager refinement has exactly one natural candidate, the direct
readout returns it without materializing the refinement. -/
theorem lazy_terminal_complete (intervals : List Interval)
    (multiplier modulus lower upper target : Nat)
    (domain : SignedDomain intervals) (separated : SignedSeparated intervals)
    (positiveMultiplier : 0 < multiplier) (positiveModulus : 0 < modulus)
    (windowOrdered : lower ≤ upper) (upperBelow : upper < modulus)
    (inside : ContainsAny
      (windowRefine intervals (multiplier : Int) (modulus : Int)
        (lower : Int) (upper : Int)) (target : Int))
    (unique : ∀ rival : Nat,
      ContainsAny (windowRefine intervals (multiplier : Int) (modulus : Int)
        (lower : Int) (upper : Int)) (rival : Int) → rival = target) :
    signedReadout intervals multiplier modulus lower upper = some target := by
  have targetMember := (lazy_refinement_mem_iff intervals multiplier modulus
    lower upper target domain positiveMultiplier positiveModulus upperBelow).mpr
    inside
  have singleton : hitUnion multiplier modulus lower upper
      (intervals.map signedToHalfOpen) = {target} := by
    ext candidate
    constructor
    · intro member
      have refined := (lazy_refinement_mem_iff intervals multiplier modulus
        lower upper candidate domain positiveMultiplier positiveModulus
        upperBelow).mp member
      have equal := unique candidate refined
      simpa only [Finset.mem_singleton] using equal
    · intro member
      have equal : candidate = target := by
        simpa only [Finset.mem_singleton] using member
      subst candidate
      exact targetMember
  have one : (hitUnion multiplier modulus lower upper
      (intervals.map signedToHalfOpen)).card = 1 := by
    rw [singleton]
    simp
  obtain ⟨candidate, returned, singletonResult, _⟩ :=
    signed_readout_complete intervals multiplier modulus lower upper
      positiveModulus windowOrdered upperBelow domain separated one
  have equal : candidate = target := by
    have member : candidate ∈ hitUnion multiplier modulus lower upper
        (intervals.map signedToHalfOpen) := by
      rw [singletonResult]
      simp
    rw [singleton] at member
    simpa only [Finset.mem_singleton] using member
  simpa only [equal] using returned

/-- Bit-bounded valid input intervals supply the direct readout's width
premise without enumerating the refinement output. -/
theorem input_half_open_width (bits : Nat) (intervals : List Interval)
    (domain : SignedDomain intervals)
    (inputUpper : ∀ interval ∈ intervals,
      interval.2 < ((2 ^ bits : Nat) : Int)) :
    ∀ interval ∈ intervals,
      (signedToHalfOpen interval).1 ≤ (signedToHalfOpen interval).2 ∧
      (signedToHalfOpen interval).2 - (signedToHalfOpen interval).1 ≤
        2 ^ bits := by
  intro interval member
  have valid := domain interval member
  have upper := inputUpper interval member
  have firstCast : (interval.1.toNat : Int) = interval.1 :=
    Int.toNat_of_nonneg valid.1
  have stopCast : (((interval.2 + 1).toNat : Nat) : Int) = interval.2 + 1 :=
    Int.toNat_of_nonneg (by omega)
  dsimp [signedToHalfOpen]
  omega

theorem lazy_terminal_euclid_calls_le
    (bits multiplier modulus lower upper : Nat) (intervals : List Interval)
    (positive : 0 < modulus) (fits : modulus < 2 ^ bits)
    (domain : SignedDomain intervals)
    (inputUpper : ∀ interval ∈ intervals,
      interval.2 < ((2 ^ bits : Nat) : Int)) :
    signedReadoutEuclidCalls intervals multiplier modulus lower upper ≤
      (2 * intervals.length + bits) * (4 * (2 * bits + 1)) :=
  signed_readout_euclid_calls_le bits bits multiplier modulus lower upper
    intervals positive fits (input_half_open_width bits intervals domain inputUpper)

end Cryptopals.PaddingLazyTerminal47
