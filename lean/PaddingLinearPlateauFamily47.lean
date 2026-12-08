import PaddingIntervals
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.PaddingLinearPlateauFamily47

open PaddingIntervals

theorem hit_multiplier_injective :
    Function.Injective (fun j : Nat => (1 + 128 * (j : Int))) := by
  intro left right same
  change (1 : Int) + 128 * (left : Int) =
    (1 : Int) + 128 * (right : Int) at same
  omega

/-- In the byte-width ratio `n = 256b`, both neighboring candidates answer
    positively on a long arithmetic progression of distinct multipliers.
    This is a geometric statement about the prefix predicate, independent of
    any probabilistic source or controller implementation. -/
theorem neighboring_candidates_share_hits (b j : Int)
    (positiveB : 0 < b) (nonnegativeJ : 0 ≤ j)
    (beforeEdge : 2 + 256 * j < b) :
    PrefixAccepted ((2 * b + 1) * (1 + 128 * j)) (256 * b) b ∧
      PrefixAccepted ((2 * b + 2) * (1 + 128 * j)) (256 * b) b := by
  have firstProduct :
      (2 * b + 1) * (1 + 128 * j) =
        (2 * b + 1 + 128 * j) + (256 * b) * j := by
    ring
  have secondProduct :
      (2 * b + 2) * (1 + 128 * j) =
        (2 * b + 2 + 256 * j) + (256 * b) * j := by
    ring
  have firstRange :
      0 ≤ 2 * b + 1 + 128 * j ∧
        2 * b + 1 + 128 * j < 256 * b := by
    omega
  have secondRange :
      0 ≤ 2 * b + 2 + 256 * j ∧
        2 * b + 2 + 256 * j < 256 * b := by
    omega
  constructor
  · unfold PrefixAccepted
    rw [firstProduct, Int.add_mul_emod_self_left,
      Int.emod_eq_of_lt firstRange.1 firstRange.2]
    constructor <;> omega
  · unfold PrefixAccepted
    rw [secondProduct, Int.add_mul_emod_self_left,
      Int.emod_eq_of_lt secondRange.1 secondRange.2]
    constructor <;> omega

/-- For every requested finite length `k`, a width in the valid byte ratio
    admits at least `k` consecutive members of that accepted progression.
    Consequently candidate count alone cannot bound the number of accepted
    nonseparating observations in the abstract prefix model. -/
theorem arbitrarily_many_shared_hits (k : Nat) :
    ∃ b : Int, 0 < b ∧
      ∀ j : Nat, j < k →
        PrefixAccepted ((2 * b + 1) * (1 + 128 * (j : Int))) (256 * b) b ∧
          PrefixAccepted ((2 * b + 2) * (1 + 128 * (j : Int))) (256 * b) b := by
  refine ⟨256 * ((k : Int) + 1), by omega, ?_⟩
  intro j less
  apply neighboring_candidates_share_hits
  · omega
  · omega
  · have jBound : (j : Int) < (k : Int) := by exact_mod_cast less
    omega

/-- The same unbounded family exists at genuine powers of 256, as required
    by the fixed-width byte representation. The modulus remains an abstract
    arithmetic witness; this does not assert an RSA prime-factor domain. -/
theorem byte_power_shared_hits (k : Nat) :
    ∃ b : Int, b = (256 : Nat) ^ (k + 1) ∧
      ∀ j : Nat, j < k →
        PrefixAccepted ((2 * b + 1) * (1 + 128 * (j : Int))) (256 * b) b ∧
          PrefixAccepted ((2 * b + 2) * (1 + 128 * (j : Int))) (256 * b) b := by
  have sizeBound : ∀ t : Nat, t + 1 ≤ 256 ^ t := by
    intro t
    induction t with
    | zero => norm_num
    | succ t ih =>
      rw [pow_succ]
      have scaled := Nat.mul_le_mul_left 256 ih
      omega
  refine ⟨((256 : Nat) ^ (k + 1) : Nat), rfl, ?_⟩
  intro j less
  apply neighboring_candidates_share_hits
  · have positivePower := sizeBound (k + 1)
    omega

  · omega
  · have jBound : (j : Int) < (k : Int) := by exact_mod_cast less
    have powerBound : 256 * (k + 1) ≤ 256 ^ (k + 1) := by
      calc
        256 * (k + 1) ≤ 256 * (256 ^ k) :=
          Nat.mul_le_mul_left 256 (sizeBound k)
        _ = 256 ^ (k + 1) := by rw [pow_succ]; omega
    have castBound : (256 : Int) * ((k : Int) + 1) ≤
        (((256 : Nat) ^ (k + 1) : Nat) : Int) := by exact_mod_cast powerBound
    omega

/-- A one-value gap keeps the two singleton candidate intervals separate.
    This variant is suitable for the executable multi-interval branch. -/
theorem separated_candidates_share_hits (b j : Int)
    (positiveB : 0 < b) (nonnegativeJ : 0 ≤ j)
    (beforeEdge : 3 + 384 * j < b) :
    PrefixAccepted ((2 * b + 1) * (1 + 128 * j)) (256 * b) b ∧
      PrefixAccepted ((2 * b + 3) * (1 + 128 * j)) (256 * b) b := by
  have first :
      PrefixAccepted ((2 * b + 1) * (1 + 128 * j)) (256 * b) b :=
    (neighboring_candidates_share_hits b j positiveB nonnegativeJ (by omega)).1
  have secondProduct :
      (2 * b + 3) * (1 + 128 * j) =
        (2 * b + 3 + 384 * j) + (256 * b) * j := by
    ring
  have secondRange :
      0 ≤ 2 * b + 3 + 384 * j ∧
        2 * b + 3 + 384 * j < 256 * b := by
    omega
  constructor
  · exact first
  · unfold PrefixAccepted
    rw [secondProduct, Int.add_mul_emod_self_left,
      Int.emod_eq_of_lt secondRange.1 secondRange.2]
    constructor <;> omega

theorem byte_power_separated_hits (k : Nat) :
    ∃ b : Int, b = (256 : Nat) ^ (k + 2) ∧
      ∀ j : Nat, j < k →
        PrefixAccepted ((2 * b + 1) * (1 + 128 * (j : Int))) (256 * b) b ∧
          PrefixAccepted ((2 * b + 3) * (1 + 128 * (j : Int))) (256 * b) b := by
  have sizeBound : ∀ t : Nat, t + 1 ≤ 256 ^ t := by
    intro t
    induction t with
    | zero => norm_num
    | succ t ih =>
      rw [pow_succ]
      have scaled := Nat.mul_le_mul_left 256 ih
      omega
  have powerIdentity : 256 ^ (k + 2) = 65536 * 256 ^ k := by
    rw [show k + 2 = k + 1 + 1 by omega, pow_succ, pow_succ]
    omega
  have powerBound : 65536 * (k + 1) ≤ 256 ^ (k + 2) := by
    rw [powerIdentity]
    exact Nat.mul_le_mul_left 65536 (sizeBound k)
  refine ⟨((256 : Nat) ^ (k + 2) : Nat), rfl, ?_⟩
  intro j less
  apply separated_candidates_share_hits
  · have positivePower := sizeBound (k + 2)
    omega
  · omega
  · have jBound : (j : Int) < (k : Int) := by exact_mod_cast less
    have castBound : (65536 : Int) * ((k : Int) + 1) ≤
        (((256 : Nat) ^ (k + 2) : Nat) : Int) := by exact_mod_cast powerBound
    omega

end Cryptopals.PaddingLinearPlateauFamily47
