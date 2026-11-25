import PaddingMultiWindowCount47
import PaddingSignedFastCount47
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingSignedMultiReadout47

open PaddingIntervals PaddingOracleHistory PaddingFastWindowCount47
open PaddingMultiWindowCount47 PaddingSignedFastCount47

def signedToHalfOpen (interval : Interval) : HalfOpenInterval :=
  (interval.1.toNat, (interval.2 + 1).toNat)

def SignedDomain (intervals : List Interval) : Prop :=
  ∀ interval ∈ intervals, 0 ≤ interval.1 ∧ interval.1 ≤ interval.2

def SignedSeparated (intervals : List Interval) : Prop :=
  intervals.Pairwise (fun first second => first.2 < second.1)

theorem signed_hit_iff (interval : Interval) (candidate multiplier modulus lower upper : Nat)
    (domain : 0 ≤ interval.1 ∧ interval.1 ≤ interval.2) :
    candidate ∈ windowHitsBetween multiplier modulus lower upper
      (signedToHalfOpen interval).1 (signedToHalfOpen interval).2 ↔
        Contains interval (candidate : Int) ∧
          lower ≤ (candidate * multiplier) % modulus ∧
          (candidate * multiplier) % modulus ≤ upper := by
  have firstCast : (interval.1.toNat : Int) = interval.1 :=
    Int.toNat_of_nonneg domain.1
  have stopCast : (((interval.2 + 1).toNat : Nat) : Int) = interval.2 + 1 :=
    Int.toNat_of_nonneg (by omega)
  simp only [signedToHalfOpen, window_hits_between_mem, Contains]
  constructor
  · intro hit
    constructor
    · omega
    · exact ⟨hit.2.2.1, hit.2.2.2⟩
  · intro hit
    exact ⟨by omega, by omega, hit.2.1, hit.2.2⟩

theorem signed_list_hits_iff
    (intervals : List Interval) (candidate multiplier modulus lower upper : Nat)
    (domain : SignedDomain intervals) :
    candidate ∈ hitUnion multiplier modulus lower upper
      (intervals.map signedToHalfOpen) ↔
        ContainsAny intervals (candidate : Int) ∧
          lower ≤ (candidate * multiplier) % modulus ∧
          (candidate * multiplier) % modulus ≤ upper := by
  rw [hitUnion_mem_iff]
  constructor
  · rintro ⟨converted, inMap, hit⟩
    obtain ⟨interval, inList, equal⟩ := List.mem_map.mp inMap
    subst converted
    have result := (signed_hit_iff interval candidate multiplier modulus lower upper
      (domain interval inList)).mp hit
    exact ⟨⟨interval, inList, result.1⟩, result.2⟩
  · rintro ⟨⟨interval, inList, inside⟩, residue⟩
    refine ⟨signedToHalfOpen interval, List.mem_map.mpr ⟨interval, inList, rfl⟩, ?_⟩
    exact (signed_hit_iff interval candidate multiplier modulus lower upper
      (domain interval inList)).mpr ⟨inside, residue⟩

theorem signed_list_hits_int_iff
    (intervals : List Interval) (candidate multiplier modulus lower upper : Nat)
    (domain : SignedDomain intervals) :
    candidate ∈ hitUnion multiplier modulus lower upper
      (intervals.map signedToHalfOpen) ↔
        ContainsAny intervals (candidate : Int) ∧
          (lower : Int) ≤ ((candidate : Int) * (multiplier : Int)) % (modulus : Int) ∧
          ((candidate : Int) * (multiplier : Int)) % (modulus : Int) ≤ (upper : Int) := by
  rw [signed_list_hits_iff intervals candidate multiplier modulus lower upper domain]
  simp only [signed_window_iff]

theorem signed_to_half_open_ordered (intervals : List Interval)
    (domain : SignedDomain intervals) :
    ∀ interval ∈ intervals.map signedToHalfOpen, interval.1 ≤ interval.2 := by
  intro converted inMap
  obtain ⟨interval, inList, equal⟩ := List.mem_map.mp inMap
  subst converted
  have bounds := domain interval inList
  have firstCast : (interval.1.toNat : Int) = interval.1 :=
    Int.toNat_of_nonneg bounds.1
  have stopCast : (((interval.2 + 1).toNat : Nat) : Int) = interval.2 + 1 :=
    Int.toNat_of_nonneg (by omega)
  dsimp [signedToHalfOpen]
  omega

theorem signed_to_half_open_separated (intervals : List Interval)
    (domain : SignedDomain intervals) (separated : SignedSeparated intervals) :
    Separated (intervals.map signedToHalfOpen) := by
  induction intervals with
  | nil => simp [Separated]
  | cons head tail ih =>
    have parts := List.pairwise_cons.mp separated
    have headBounds := domain head (by simp)
    have tailDomain : SignedDomain tail := by
      intro interval member
      exact domain interval (List.mem_cons_of_mem _ member)
    apply List.pairwise_cons.mpr
    constructor
    · intro converted inMap
      obtain ⟨interval, inTail, equal⟩ := List.mem_map.mp inMap
      subst converted
      have intervalBounds := tailDomain interval inTail
      have before := parts.1 interval inTail
      have headStop : (((head.2 + 1).toNat : Nat) : Int) = head.2 + 1 :=
        Int.toNat_of_nonneg (by omega)
      have intervalFirst : (interval.1.toNat : Int) = interval.1 :=
        Int.toNat_of_nonneg intervalBounds.1
      dsimp [signedToHalfOpen]
      omega
    · exact ih tailDomain parts.2

theorem signed_multi_count_eq_card
    (intervals : List Interval) (multiplier modulus lower upper : Nat)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus)
    (domain : SignedDomain intervals) (separated : SignedSeparated intervals) :
    countMany multiplier modulus lower upper (intervals.map signedToHalfOpen) =
      (hitUnion multiplier modulus lower upper
        (intervals.map signedToHalfOpen)).card :=
  countMany_eq_card multiplier modulus lower upper _ positive windowOrdered
    upperBound (signed_to_half_open_ordered intervals domain)
    (signed_to_half_open_separated intervals domain separated)

def signedReadout (intervals : List Interval)
    (multiplier modulus lower upper : Nat) : Option Nat :=
  readoutMany multiplier modulus lower upper (intervals.map signedToHalfOpen)

theorem signed_readout_sound
    (intervals : List Interval) (multiplier modulus lower upper candidate : Nat)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus)
    (domain : SignedDomain intervals) (separated : SignedSeparated intervals)
    (returned : signedReadout intervals multiplier modulus lower upper = some candidate) :
    ContainsAny intervals (candidate : Int) ∧
      (lower : Int) ≤ ((candidate : Int) * (multiplier : Int)) % (modulus : Int) ∧
      ((candidate : Int) * (multiplier : Int)) % (modulus : Int) ≤ (upper : Int) ∧
      (hitUnion multiplier modulus lower upper
        (intervals.map signedToHalfOpen)).card = 1 := by
  have result := readoutMany_sound multiplier modulus lower upper
    (intervals.map signedToHalfOpen) candidate positive windowOrdered upperBound
    (signed_to_half_open_ordered intervals domain)
    (signed_to_half_open_separated intervals domain separated) returned
  have inside := (signed_list_hits_int_iff intervals candidate multiplier modulus
    lower upper domain).mp result.1
  exact ⟨inside.1, inside.2.1, inside.2.2, result.2⟩

theorem signed_readout_complete
    (intervals : List Interval) (multiplier modulus lower upper : Nat)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus)
    (domain : SignedDomain intervals) (separated : SignedSeparated intervals)
    (one : (hitUnion multiplier modulus lower upper
      (intervals.map signedToHalfOpen)).card = 1) :
    ∃ candidate,
      signedReadout intervals multiplier modulus lower upper = some candidate ∧
      hitUnion multiplier modulus lower upper
        (intervals.map signedToHalfOpen) = {candidate} ∧
      ContainsAny intervals (candidate : Int) := by
  obtain ⟨candidate, returned, singleton⟩ :=
    readoutMany_complete multiplier modulus lower upper
      (intervals.map signedToHalfOpen) positive windowOrdered upperBound
      (signed_to_half_open_ordered intervals domain)
      (signed_to_half_open_separated intervals domain separated) one
  have member : candidate ∈ hitUnion multiplier modulus lower upper
      (intervals.map signedToHalfOpen) := by
    rw [singleton]
    simp
  have inside := (signed_list_hits_int_iff intervals candidate multiplier modulus
    lower upper domain).mp member
  exact ⟨candidate, returned, singleton, inside.1⟩

end Cryptopals.PaddingSignedMultiReadout47
