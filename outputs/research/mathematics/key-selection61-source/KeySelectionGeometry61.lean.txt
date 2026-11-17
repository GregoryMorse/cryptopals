import Mathlib.Algebra.Module.Basic
import Mathlib.Tactic.FieldSimp
import Mathlib.Tactic.LinearCombination

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.KeySelectionGeometry61

variable {F G : Type} [Field F] [AddCommGroup G] [Module F G]

def coefficient (u v chosen : F) : F := u + v*chosen
def selectedBase (u v : F) (point : G) (chosen : F) : G := (coefficient u v chosen)⁻¹ • point
def selectedPublic (u v : F) (point : G) (chosen : F) : G := chosen • selectedBase u v point chosen

theorem scalar_action_injective (point : G) (nonzero : point ≠ 0) :
    Function.Injective (fun scalar : F => scalar • point) := by
  intro left right same
  change left • point = right • point at same
  by_contra different
  have scalarNonzero : left-right ≠ 0 := sub_ne_zero.mpr different
  have killed : (left-right) • point = 0 := by rw [sub_smul, same, sub_self]
  have recovered := congrArg (fun value : G => (left-right)⁻¹ • value) killed
  rw [← mul_smul, inv_mul_cancel₀ scalarNonzero, one_smul, smul_zero] at recovered
  exact nonzero recovered

theorem coefficient_zero_unique (u v left right : F) (vNonzero : v ≠ 0)
    (leftZero : coefficient u v left = 0) (rightZero : coefficient u v right = 0) : left = right := by
  apply mul_left_cancel₀ vNonzero
  have same : u+v*left = u+v*right := leftZero.trans rightZero.symm
  exact add_left_cancel same

theorem selected_base_injective (u v : F) (point : G) (vNonzero : v ≠ 0) (pointNonzero : point ≠ 0) :
    Function.Injective (selectedBase u v point) := by
  intro left right same
  have scalarSame := scalar_action_injective point pointNonzero same
  have coefficients := inv_inj.mp scalarSame
  exact mul_left_cancel₀ vNonzero (add_left_cancel coefficients)

theorem selected_public_injective (u v : F) (point : G) (uNonzero : u ≠ 0) (pointNonzero : point ≠ 0)
    (left right : F) (leftValid : coefficient u v left ≠ 0) (rightValid : coefficient u v right ≠ 0)
    (same : selectedPublic u v point left = selectedPublic u v point right) : left = right := by
  have scaled : (left*(coefficient u v left)⁻¹) • point = (right*(coefficient u v right)⁻¹) • point := by
    simpa only [selectedPublic, selectedBase, mul_smul] using same
  have fractions : left / coefficient u v left = right / coefficient u v right := by
    simpa only [div_eq_mul_inv] using scalar_action_injective point pointNonzero scaled
  have cross := (div_eq_div_iff leftValid rightValid).mp fractions
  unfold coefficient at cross
  apply mul_left_cancel₀ uNonzero
  linear_combination cross

theorem verification_recovers (u v chosen : F) (point : G) (valid : coefficient u v chosen ≠ 0) :
    u • selectedBase u v point chosen + v • selectedPublic u v point chosen = point := by
  calc
    _ = coefficient u v chosen • selectedBase u v point chosen := by
      simp only [coefficient, selectedPublic, add_smul, mul_smul]
    _ = point := by
      rw [selectedBase, ← mul_smul, mul_inv_cancel₀ valid, one_smul]

theorem selected_base_nonzero (u v chosen : F) (point : G)
    (valid : coefficient u v chosen ≠ 0) (pointNonzero : point ≠ 0) : selectedBase u v point chosen ≠ 0 := by
  intro zero
  have recovered := congrArg (fun value : G => coefficient u v chosen • value) zero
  simp only [selectedBase, ← mul_smul, mul_inv_cancel₀ valid, one_smul, smul_zero] at recovered
  exact pointNonzero recovered

/-- The zero-message-coefficient case is algebraically different: keeping
the same verification point forces the same public point for every nonzero
chosen private scalar. This is not a random-search failure. -/
theorem zero_coefficient_public (v chosen : F) (publicPoint : G)
    (vNonzero : v ≠ 0) (chosenNonzero : chosen ≠ 0) :
    selectedPublic 0 v (v • publicPoint) chosen = publicPoint := by
  unfold selectedPublic selectedBase coefficient
  rw [zero_add, ← mul_smul, ← mul_smul]
  have scalar : chosen * ((v*chosen)⁻¹*v) = 1 := by field_simp
  rw [mul_assoc, scalar, one_smul]

/-- Negating the verification point gives the opposite public point in the
degenerate case. An x-only verification predicate can retain acceptance. -/
theorem zero_coefficient_opposite_public (v chosen : F) (publicPoint : G)
    (vNonzero : v ≠ 0) (chosenNonzero : chosen ≠ 0) :
    selectedPublic 0 v (-(v • publicPoint)) chosen = -publicPoint := by
  simpa only [smul_neg] using zero_coefficient_public v chosen (-publicPoint) vNonzero chosenNonzero

end Cryptopals.KeySelectionGeometry61
