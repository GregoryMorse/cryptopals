import BoundedDiscreteLog
import Mathlib.GroupTheory.OrderOfElement

/-! A finite first-match table and giant-step search modeling the bounded-log
    fallback's control flow. The hosts use hash tables for the baby lookup;
    proving that representation refines this ordered finite lookup remains a
    separate obligation. -/
namespace Cryptopals.ExecutableBoundedLog

open Cryptopals.BoundedDiscreteLog

def babyLookup {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (width : Nat) (value : G) : Option Nat :=
  (List.range width).find? (fun baby => decide (base ^ baby = value))

theorem baby_lookup_sound {G : Type*} [CommGroup G] [DecidableEq G]
    (base value : G) (width baby : Nat)
    (found : babyLookup base width value = some baby) :
    baby < width ∧ base ^ baby = value := by
  have h := (List.find?_range_eq_some.mp found)
  exact ⟨List.mem_range.mp h.2.1, by simpa using h.1⟩

theorem baby_lookup_complete_min {G : Type*} [CommGroup G] [DecidableEq G]
    (base value : G) (width witness : Nat)
    (within : witness < width) (witnessMatches : base ^ witness = value) :
    ∃ baby, babyLookup base width value = some baby ∧
      baby ≤ witness ∧ base ^ baby = value := by
  have nonempty : babyLookup base width value ≠ none := by
    intro absent
    have noMatch := (List.find?_range_eq_none.mp absent) witness within
    simp [witnessMatches] at noMatch
  cases h : babyLookup base width value with
  | none => contradiction
  | some baby =>
    have sound := baby_lookup_sound base value width baby h
    have least : baby ≤ witness := by
      by_contra notLe
      have noEarlier := (List.find?_range_eq_some.mp h).2.2 witness (by omega)
      simp [witnessMatches] at noEarlier
    exact ⟨baby, rfl, least, sound.2⟩

def giantStep {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper width giant : Nat) : Option Nat :=
  match babyLookup base width (target / base ^ (giant * width)) with
  | none => none
  | some baby =>
    let candidate := giant * width + baby
    if candidate ≤ upper ∧ base ^ candidate = target then some candidate else none

def boundedLog {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) : Option Nat :=
  let width := Nat.sqrt upper + 1
  (List.range width).findSome? (giantStep base target upper width)

theorem baby_walk_step {G : Type*} [CommGroup G] (base : G) (index : Nat) :
    base ^ index * base = base ^ (index + 1) := by
  rw [pow_succ]

theorem giant_walk_step {G : Type*} [CommGroup G]
    (base target : G) (width index : Nat) :
    (target / base ^ (index * width)) * (base ^ width)⁻¹ =
      target / base ^ ((index + 1) * width) := by
  simp only [Nat.add_mul, one_mul, pow_add, div_eq_mul_inv, mul_inv_rev]
  rw [mul_assoc, mul_comm ((base ^ (index * width))⁻¹) ((base ^ width)⁻¹)]

theorem giant_step_sound {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper width giant candidate : Nat)
    (found : giantStep base target upper width giant = some candidate) :
    candidate ≤ upper ∧ base ^ candidate = target := by
  unfold giantStep at found
  split at found
  · contradiction
  · dsimp only at found
    split_ifs at found with accepted
    · cases found
      exact accepted

theorem bounded_log_sound {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper candidate : Nat)
    (found : boundedLog base target upper = some candidate) :
    candidate ≤ upper ∧ base ^ candidate = target := by
  change (List.range (Nat.sqrt upper + 1)).findSome?
    (giantStep base target upper (Nat.sqrt upper + 1)) = some candidate at found
  obtain ⟨giant, _, stepFound⟩ := List.exists_of_findSome?_eq_some found
  exact giant_step_sound base target upper (Nat.sqrt upper + 1) giant candidate stepFound

theorem giant_step_complete {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper width giant baby : Nat)
    (babyWithin : baby < width)
    (certificate : target / base ^ (giant * width) = base ^ baby)
    (candidateWithin : giant * width + baby ≤ upper) :
    ∃ candidate, giantStep base target upper width giant = some candidate := by
  obtain ⟨chosen, found, chosenLe, chosenMatches⟩ :=
    baby_lookup_complete_min base (target / base ^ (giant * width))
      width baby babyWithin certificate.symm
  have within : giant * width + chosen ≤ upper := by omega
  have correct : base ^ (giant * width + chosen) = target := by
    rw [pow_add, chosenMatches]
    simp [div_eq_mul_inv, mul_comm, mul_left_comm]
  refine ⟨giant * width + chosen, ?_⟩
  simp [giantStep, found, within, correct]

/-- The finite first-match table and finite giant loop return a verified log
    for every target known to lie in the inclusive interval. -/
theorem bounded_log_complete {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (exponent upper : Nat)
    (within : exponent ≤ upper) (targetValue : target = base ^ exponent) :
    ∃ candidate, boundedLog base target upper = some candidate ∧
      candidate ≤ upper ∧ base ^ candidate = target := by
  obtain ⟨giant, giantIn, baby, babyIn, split, equation⟩ :=
    multiplicative_host_scan_contains_log base target exponent upper
      within targetValue
  obtain ⟨candidate, stepFound⟩ :=
    giant_step_complete base target upper (Nat.sqrt upper + 1) giant baby
      (List.mem_range.mp babyIn) equation (by omega)
  have someResult : (boundedLog base target upper).isSome := by
    apply List.findSome?_isSome_iff.mpr
    exact ⟨giant, giantIn, by simp [stepFound]⟩
  cases result : boundedLog base target upper with
  | none => simp [result] at someResult
  | some answer =>
    have sound := bounded_log_sound base target upper answer result
    exact ⟨answer, rfl, sound.1, sound.2⟩

/-- A bounded search recovers the original exponent, not just an equivalent
    group element, when the entire interval is shorter than the base's order. -/
theorem bounded_log_recovers_exponent {G : Type*} [CommGroup G]
    [DecidableEq G] (base target : G) (exponent upper : Nat)
    (within : exponent ≤ upper) (targetValue : target = base ^ exponent)
    (orderBound : upper < orderOf base) :
    boundedLog base target upper = some exponent := by
  obtain ⟨candidate, found, candidateWithin, candidateValue⟩ :=
    bounded_log_complete base target exponent upper within targetValue
  have exact : candidate = exponent :=
    pow_injOn_Iio_orderOf
      (lt_of_le_of_lt candidateWithin orderBound)
      (lt_of_le_of_lt within orderBound)
      (candidateValue.trans targetValue)
  simpa [exact] using found

/-- The early-repeat branch keeps only the entries before the first duplicate.
    That table still finds every target in the generated subgroup, and its
    returned exponent remains inside the host's original interval. -/
theorem early_repeat_lookup_complete {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (upper earlier later exponent : Nat)
    (repeated : base ^ earlier = base ^ later)
    (ordered : earlier < later)
    (detected : later < Nat.sqrt upper + 1) :
    ∃ baby, babyLookup base later (base ^ exponent) = some baby ∧
      baby ≤ upper ∧ base ^ baby = base ^ exponent := by
  obtain ⟨representative, representativeWithin, representativeMatches⟩ :=
    repeated_multiplicative_baby_covers_subgroup base earlier later exponent
      repeated ordered
  obtain ⟨baby, found, minimal, babyMatches⟩ :=
    baby_lookup_complete_min base (base ^ exponent) later representative
      representativeWithin representativeMatches
  have sqrtBound := Nat.sqrt_le_self upper
  refine ⟨baby, found, ?_, babyMatches⟩
  omega

/-- The same first-match search applies to elliptic-curve point addition via
    Lean's additive/multiplicative group equivalence. -/
def boundedAdditiveLog {G : Type*} [AddCommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) : Option Nat :=
  boundedLog (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper

theorem bounded_additive_log_sound {G : Type*} [AddCommGroup G] [DecidableEq G]
    (base target : G) (upper candidate : Nat)
    (found : boundedAdditiveLog base target upper = some candidate) :
    candidate ≤ upper ∧ candidate • base = target := by
  obtain ⟨within, groupEquation⟩ :=
    bounded_log_sound (Multiplicative.ofAdd base)
      (Multiplicative.ofAdd target) upper candidate found
  refine ⟨within, ?_⟩
  have additiveEquation := congrArg Multiplicative.toAdd groupEquation
  simpa [toAdd_pow] using additiveEquation

theorem bounded_additive_log_complete {G : Type*} [AddCommGroup G]
    [DecidableEq G] (base target : G) (exponent upper : Nat)
    (within : exponent ≤ upper) (targetValue : target = exponent • base) :
    ∃ candidate, boundedAdditiveLog base target upper = some candidate ∧
      candidate ≤ upper ∧ candidate • base = target := by
  have multiplicativeTarget :
      Multiplicative.ofAdd target = (Multiplicative.ofAdd base) ^ exponent := by
    rw [targetValue, ofAdd_nsmul]
  obtain ⟨candidate, found, bound, equation⟩ :=
    bounded_log_complete (Multiplicative.ofAdd base)
      (Multiplicative.ofAdd target) exponent upper within multiplicativeTarget
  refine ⟨candidate, found, bound, ?_⟩
  have additiveEquation := congrArg Multiplicative.toAdd equation
  simpa [toAdd_pow] using additiveEquation

theorem bounded_additive_log_recovers_exponent {G : Type*} [AddCommGroup G]
    [DecidableEq G] (base target : G) (exponent upper : Nat)
    (within : exponent ≤ upper) (targetValue : target = exponent • base)
    (orderBound : upper < orderOf (Multiplicative.ofAdd base)) :
    boundedAdditiveLog base target upper = some exponent := by
  have multiplicativeTarget :
      Multiplicative.ofAdd target = (Multiplicative.ofAdd base) ^ exponent := by
    rw [targetValue, ofAdd_nsmul]
  exact bounded_log_recovers_exponent (Multiplicative.ofAdd base)
    (Multiplicative.ofAdd target) exponent upper within multiplicativeTarget orderBound

theorem giant_branch_fixture :
    boundedAdditiveLog (7 : ZMod 101) (57 : ZMod 101) 40 = some 37 := by
  have root : Nat.sqrt 40 = 6 := by
    symm
    apply Nat.eq_sqrt.mpr
    constructor <;> decide
  unfold boundedAdditiveLog boundedLog
  rw [root]
  decide

theorem repeated_baby_fixture :
    boundedAdditiveLog (4 : ZMod 12) (4 : ZMod 12) 20 = some 1 := by
  have root : Nat.sqrt 20 = 4 := by
    symm
    apply Nat.eq_sqrt.mpr
    constructor <;> decide
  unfold boundedAdditiveLog boundedLog
  rw [root]
  decide

end Cryptopals.ExecutableBoundedLog
