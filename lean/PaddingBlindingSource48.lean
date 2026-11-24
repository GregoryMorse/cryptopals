import PaddingBlindingDensity48
import PaddingBlindingTail48
import Mathlib.Data.Fintype.BigOperators

set_option autoImplicit false

namespace Cryptopals.PaddingBlindingSource48
open Cryptopals.PaddingUnitPermutation48
open Cryptopals.PaddingBlindingDensity48
open Cryptopals.PaddingBlindingTail48

/-- Exact count of independent raw factor tuples that miss an arbitrary
    property at every position. -/
theorem all_bad_tuple_count (modulus draws : Nat) (property : Fin modulus → Prop)
    [DecidablePred property]
    [DecidablePred (fun factor : Fin modulus => ¬property factor)]
    [DecidablePred (fun words : Fin draws → Fin modulus =>
      ∀ index, ¬property (words index))] :
    Fintype.card {words : Fin draws → Fin modulus //
      ∀ index, ¬property (words index)} =
      (Fintype.card {factor : Fin modulus // ¬property factor}) ^ draws := by
  classical
  let restricted :
      {words : Fin draws → Fin modulus // ∀ index, ¬property (words index)} ≃
        (Fin draws → {factor : Fin modulus // ¬property factor}) :=
    { toFun := fun words index => ⟨words.val index, words.property index⟩
      invFun := fun factors => ⟨(fun index => (factors index).val),
        (fun index => (factors index).property)⟩
      left_inv := by
        intro words
        apply Subtype.ext
        funext index
        rfl
      right_inv := by
        intro factors
        funext index
        apply Subtype.ext
        rfl }
  calc
    Fintype.card {words : Fin draws → Fin modulus //
        ∀ index, ¬property (words index)} =
      Fintype.card (Fin draws → {factor : Fin modulus // ¬property factor}) :=
        Fintype.card_congr restricted
    _ = (Fintype.card {factor : Fin modulus // ¬property factor}) ^ draws := by
      exact Fintype.card_pi_const _ _

theorem all_bad_tuple_complement_count (modulus draws : Nat)
    (property : Fin modulus → Prop)
    [DecidablePred property]
    [DecidablePred (fun factor : Fin modulus => ¬property factor)]
    [DecidablePred (fun words : Fin draws → Fin modulus =>
      ∀ index, ¬property (words index))] :
    Fintype.card {words : Fin draws → Fin modulus //
      ∀ index, ¬property (words index)} =
      (modulus - Fintype.card {factor : Fin modulus // property factor}) ^ draws := by
  rw [all_bad_tuple_count, Fintype.card_subtype_compl]
  simp only [Fintype.card_fin]

noncomputable def goodFactorCount (message bound modulus : Nat) : Nat := by
  classical
  exact Fintype.card {factor : Fin modulus //
    UnitPrefix bound modulus (multiplyResidue message modulus factor)}

noncomputable def allBadDrawCount (message bound modulus draws : Nat) : Nat := by
  classical
  exact Fintype.card {words : Fin draws → Fin modulus //
    ∀ index, ¬UnitPrefix bound modulus
      (multiplyResidue message modulus (words index))}

theorem all_bad_draw_count_eq (message bound modulus draws : Nat) :
    allBadDrawCount message bound modulus draws =
      (modulus - goodFactorCount message bound modulus) ^ draws := by
  classical
  unfold allBadDrawCount goodFactorCount
  exact all_bad_tuple_complement_count modulus draws
    (fun factor => UnitPrefix bound modulus (multiplyResidue message modulus factor))

/-- Uniform independent canonical factor draws: the blinding-search
    exhaustion event has at most 2^-129 of the full raw source space. -/
theorem uniform_blinding_exhaustion_129 (message blocks p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (unitMessage : Nat.Coprime message (p * q))
    (inside : 3 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks)) :
    ((allBadDrawCount message (4 * blocks) (p * q) (129 * 262144) : Nat) : ℚ) /
        ((p * q : Nat) : ℚ) ^ (129 * 262144) ≤
      (1 : ℚ) / 2 ^ 129 := by
  classical
  let modulus := p * q
  let good := goodFactorCount message (4 * blocks) modulus
  have modulusPositive : 0 < modulus := Nat.mul_pos primeP.pos primeQ.pos
  have goodLower : modulus ≤ 262144 * good := by
    simpa only [modulus, good, goodFactorCount] using
      uniform_factor_hit_ratio_262144 message blocks p q primeP primeQ
        distinct unitMessage inside byteWidth
  have goodUpper : good ≤ modulus := by
    unfold good goodFactorCount
    simpa only [Fintype.card_fin] using
      (Fintype.card_subtype_le
        (fun factor : Fin modulus =>
          UnitPrefix (4 * blocks) modulus (multiplyResidue message modulus factor)))
  have complementBound : 262144 * (modulus - good) ≤ 262143 * modulus := by omega
  have fractionBound : (((modulus - good : Nat) : ℚ) / (modulus : ℚ)) ≤
      (262143 : ℚ) / 262144 := by
    apply (div_le_div_iff₀ (by exact_mod_cast modulusPositive)
      (by norm_num : (0 : ℚ) < 262144)).mpr
    have castBound : (((modulus - good : Nat) : ℚ) * 262144) ≤
        (262143 : ℚ) * modulus := by
      exact_mod_cast (by simpa only [mul_comm] using complementBound)
    exact castBound
  have nonnegativeFraction : 0 ≤ (((modulus - good : Nat) : ℚ) / modulus) := by
    exact div_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _)
  have tail := bounded_failure_ratio_129
    (((modulus - good : Nat) : ℚ) / modulus)
    nonnegativeFraction fractionBound
  rw [div_pow, ← Nat.cast_pow] at tail
  simpa only [all_bad_draw_count_eq, modulus, good] using tail

end Cryptopals.PaddingBlindingSource48
