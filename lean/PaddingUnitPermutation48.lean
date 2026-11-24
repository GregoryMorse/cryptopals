import Mathlib.Data.Nat.ModEq
import Mathlib.Data.Fintype.Card
import Mathlib.Data.Fintype.Fin

set_option autoImplicit false

namespace Cryptopals.PaddingUnitPermutation48

/-- Multiply a canonical residue by a fixed message and reduce modulo the
    same modulus. -/
def multiplyResidue (message modulus : Nat) (factor : Fin modulus) : Fin modulus :=
  ⟨message * factor.val % modulus, Nat.mod_lt _ (by have := factor.isLt; omega)⟩

theorem multiply_residue_injective (message modulus : Nat)
    (unitMessage : Nat.Coprime message modulus) :
    Function.Injective (multiplyResidue message modulus) := by
  intro left right equalImage
  apply Fin.ext
  have equalRemainder : message * left.val % modulus =
      message * right.val % modulus := congrArg Fin.val equalImage
  have congruent : message * left.val ≡ message * right.val [MOD modulus] :=
    equalRemainder
  have gcdRelation : Nat.gcd modulus message = 1 := by
    simpa only [Nat.gcd_comm] using unitMessage
  exact (Nat.ModEq.cancel_left_of_coprime gcdRelation congruent).eq_of_lt_of_lt
    left.isLt right.isLt

theorem multiply_residue_bijective (message modulus : Nat)
    (unitMessage : Nat.Coprime message modulus) :
    Function.Bijective (multiplyResidue message modulus) := by
  have injective := multiply_residue_injective message modulus unitMessage
  exact ⟨injective, Finite.surjective_of_injective injective⟩

noncomputable def multiplyResidueEquiv (message modulus : Nat)
    (unitMessage : Nat.Coprime message modulus) : Fin modulus ≃ Fin modulus :=
  Equiv.ofBijective (multiplyResidue message modulus)
    (multiply_residue_bijective message modulus unitMessage)

/-- Multiplication by a unit preserves the exact finite count of any
    target property, including a prefix predicate or a unit-prefix predicate. -/
theorem predicate_hit_count (message modulus : Nat)
    (unitMessage : Nat.Coprime message modulus) (property : Fin modulus → Prop)
    [DecidablePred property] :
    Fintype.card {factor : Fin modulus // property (multiplyResidue message modulus factor)} =
      Fintype.card {target : Fin modulus // property target} := by
  classical
  let permutation := multiplyResidueEquiv message modulus unitMessage
  let restricted :
      {factor : Fin modulus // property (multiplyResidue message modulus factor)} ≃
        {target : Fin modulus // property target} :=
    { toFun := fun factor => ⟨permutation factor.val, factor.property⟩
      invFun := fun target => ⟨permutation.symm target.val, by
        change property (permutation (permutation.symm target.val))
        simpa using target.property⟩
      left_inv := by
        intro factor
        apply Subtype.ext
        exact permutation.symm_apply_apply factor.val
      right_inv := by
        intro target
        apply Subtype.ext
        exact permutation.apply_symm_apply target.val }
  exact Fintype.card_congr restricted

def UnitPrefix (bound modulus : Nat) (target : Fin modulus) : Prop :=
  2 * bound ≤ target.val ∧ target.val < 3 * bound ∧
    Nat.Coprime target.val modulus

/-- Among all canonical factors, the exact number that land a unit message
    in the unit prefix equals the number of unit targets in that prefix. -/
theorem unit_prefix_hit_count (message bound modulus : Nat)
    (unitMessage : Nat.Coprime message modulus)
    [DecidablePred (UnitPrefix bound modulus)] :
    Fintype.card {factor : Fin modulus //
      UnitPrefix bound modulus (multiplyResidue message modulus factor)} =
    Fintype.card {target : Fin modulus // UnitPrefix bound modulus target} := by
  exact predicate_hit_count message modulus unitMessage (UnitPrefix bound modulus)

end Cryptopals.PaddingUnitPermutation48
