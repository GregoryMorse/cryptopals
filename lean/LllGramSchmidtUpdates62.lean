import Mathlib.LinearAlgebra.Matrix.DotProduct
import Mathlib.Tactic.FieldSimp
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Ring

set_option autoImplicit false

/-! Exact rational algebra of the LLL size-reduction and adjacent-swap
updates. This is independent of any protocol or recovery experiment. -/
namespace Cryptopals.LllGramSchmidtUpdates62

abbrev Vector (n : Nat) := Fin n → Rat

def norm {n : Nat} (v : Vector n) : Rat := v ⬝ᵥ v

def coefficient {n : Nat} (v u : Vector n) : Rat := (v ⬝ᵥ u) / norm u

def residual {n : Nat} (v u : Vector n) (c : Rat) : Vector n := v - c • u

def combined {n : Nat} (u v : Vector n) (m : Rat) : Rat :=
  norm v + m * m * norm u

def swapFirst {n : Nat} (u v : Vector n) (m : Rat) : Vector n := v + m • u

def swapMu {n : Nat} (u v : Vector n) (m : Rat) : Rat :=
  m * norm u / combined u v m

def swapSecond {n : Nat} (u v : Vector n) (m : Rat) : Vector n :=
  u - swapMu u v m • swapFirst u v m

theorem norm_nonnegative {n : Nat} (v : Vector n) : 0 ≤ norm v := by
  exact Finset.sum_nonneg (fun i _ => mul_self_nonneg (v i))

theorem norm_positive_iff {n : Nat} (v : Vector n) : 0 < norm v ↔ v ≠ 0 := by
  have zero : norm v = 0 ↔ v = 0 := dotProduct_self_eq_zero
  constructor
  · intro positive vanishes
    have : norm v = 0 := zero.mpr vanishes
    linarith
  · intro nonzero
    exact lt_of_le_of_ne (norm_nonnegative v) (fun equal => nonzero (zero.mp equal.symm))

theorem projection_orthogonal {n : Nat} (v u : Vector n) (hu : norm u ≠ 0) :
    residual v u (coefficient v u) ⬝ᵥ u = 0 := by
  simp only [residual, coefficient, sub_dotProduct, smul_dotProduct, smul_eq_mul]
  change (v ⬝ᵥ u) - (v ⬝ᵥ u) / norm u * norm u = 0
  rw [div_mul_cancel₀ _ hu, sub_self]

theorem projection_preserves_orthogonality {n : Nat} (v u w : Vector n) (c : Rat)
    (hv : v ⬝ᵥ w = 0) (hu : u ⬝ᵥ w = 0) : residual v u c ⬝ᵥ w = 0 := by
  simp only [residual, sub_dotProduct, smul_dotProduct, smul_eq_mul, hv, hu,
    mul_zero, sub_zero]

theorem projection_reconstruction {n : Nat} (v u : Vector n) (c : Rat) :
    residual v u c + c • u = v := by
  exact sub_add_cancel _ _

theorem size_reduction_coefficient {n : Nat} (v u w : Vector n) (k : Rat) :
    coefficient (v - k • u) w = coefficient v w - k * coefficient u w := by
  simp only [coefficient, sub_dotProduct, smul_dotProduct, smul_eq_mul]
  ring

theorem size_reduction_pivot {n : Nat} (v u : Vector n) (k : Rat)
    (hu : norm u ≠ 0) : coefficient (v - k • u) u = coefficient v u - k := by
  rw [size_reduction_coefficient]
  change coefficient v u - k * (norm u / norm u) = coefficient v u - k
  rw [div_self hu, mul_one]

theorem size_reduction_residual {n : Nat} (v u : Vector n) (k : Rat)
    (hu : norm u ≠ 0) :
    residual (v - k • u) u (coefficient (v - k • u) u) =
      residual v u (coefficient v u) := by
  rw [size_reduction_pivot v u k hu]
  funext i
  simp only [residual, Pi.sub_apply, Pi.smul_apply, smul_eq_mul]
  ring

theorem combined_positive {n : Nat} (u v : Vector n) (m : Rat)
    (hv : 0 < norm v) : 0 < combined u v m := by
  have nonnegative := mul_nonneg (mul_self_nonneg m) (norm_nonnegative u)
  exact add_pos_of_pos_of_nonneg hv nonnegative

theorem swap_first_norm {n : Nat} (u v : Vector n) (m : Rat)
    (orthogonal : u ⬝ᵥ v = 0) : norm (swapFirst u v m) = combined u v m := by
  have reverse : v ⬝ᵥ u = 0 := (dotProduct_comm v u).trans orthogonal
  simp only [norm, swapFirst, combined, add_dotProduct, dotProduct_add,
    smul_dotProduct, dotProduct_smul, smul_eq_mul, orthogonal, reverse]
  ring

theorem swap_orthogonal {n : Nat} (u v : Vector n) (m : Rat)
    (orthogonal : u ⬝ᵥ v = 0) (nonzero : combined u v m ≠ 0) :
    swapSecond u v m ⬝ᵥ swapFirst u v m = 0 := by
  have firstNorm := swap_first_norm u v m orthogonal
  simp only [swapSecond, sub_dotProduct, smul_dotProduct, smul_eq_mul]
  change (u ⬝ᵥ swapFirst u v m) - swapMu u v m * norm (swapFirst u v m) = 0
  rw [firstNorm]
  simp only [swapFirst, dotProduct_add, dotProduct_smul, smul_eq_mul, orthogonal,
    zero_add, swapMu, div_mul_cancel₀ _ nonzero]
  exact sub_self _

theorem swap_second_norm {n : Nat} (u v : Vector n) (m : Rat)
    (orthogonal : u ⬝ᵥ v = 0) (nonzero : combined u v m ≠ 0) :
    norm (swapSecond u v m) = norm u * norm v / combined u v m := by
  have reverse : v ⬝ᵥ u = 0 := (dotProduct_comm v u).trans orthogonal
  simp only [norm, swapSecond, swapFirst, sub_dotProduct, dotProduct_sub,
    add_dotProduct, dotProduct_add, smul_dotProduct, dotProduct_smul,
    smul_eq_mul, orthogonal, reverse]
  unfold swapMu
  field_simp
  simp only [combined, norm]
  ring

theorem swap_preserves_norm_product {n : Nat} (u v : Vector n) (m : Rat)
    (orthogonal : u ⬝ᵥ v = 0) (nonzero : combined u v m ≠ 0) :
    norm (swapFirst u v m) * norm (swapSecond u v m) = norm u * norm v := by
  rw [swap_first_norm u v m orthogonal, swap_second_norm u v m orthogonal nonzero]
  exact mul_div_cancel₀ _ nonzero

theorem swap_second_positive {n : Nat} (u v : Vector n) (m : Rat)
    (orthogonal : u ⬝ᵥ v = 0) (hu : 0 < norm u) (hv : 0 < norm v) :
    0 < norm (swapSecond u v m) := by
  have positive := combined_positive u v m hv
  rw [swap_second_norm u v m orthogonal (ne_of_gt positive)]
  exact div_pos (mul_pos hu hv) positive

theorem swap_later_second_coefficient {n : Nat} (x u v : Vector n) (m : Rat)
    (orthogonal : u ⬝ᵥ v = 0) (hu : norm u ≠ 0) (hv : norm v ≠ 0)
    (hc : combined u v m ≠ 0) :
    coefficient x (swapSecond u v m) = coefficient x u - m * coefficient x v := by
  unfold coefficient
  rw [swap_second_norm u v m orthogonal hc]
  simp only [swapSecond, dotProduct_sub, dotProduct_smul, swapFirst,
    dotProduct_add, smul_eq_mul, swapMu]
  field_simp
  simp only [combined, norm]
  ring

theorem swap_later_first_coefficient {n : Nat} (x u v : Vector n) (m : Rat)
    (orthogonal : u ⬝ᵥ v = 0) (hu : norm u ≠ 0) (hv : norm v ≠ 0)
    (hc : combined u v m ≠ 0) :
    coefficient x (swapFirst u v m) = coefficient x v +
      swapMu u v m * coefficient x (swapSecond u v m) := by
  rw [swap_later_second_coefficient x u v m orthogonal hu hv hc]
  unfold coefficient
  rw [swap_first_norm u v m orthogonal]
  simp only [swapFirst, dotProduct_add, dotProduct_smul, smul_eq_mul, swapMu]
  field_simp
  simp only [combined, norm]
  ring

theorem lovasz_equivalent {n : Nat} (u v : Vector n) (m delta : Rat) :
    norm v < (delta - m * m) * norm u ↔ combined u v m < delta * norm u := by
  unfold combined
  constructor <;> intro bound <;> nlinarith

theorem lovasz_swap_potential_drop {n : Nat} (u v : Vector n) (m delta : Rat)
    (hu : 0 < norm u) (swap : norm v < (delta - m * m) * norm u) :
    combined u v m / norm u < delta := by
  exact (div_lt_iff₀ hu).mpr ((lovasz_equivalent u v m delta).mp swap)

end Cryptopals.LllGramSchmidtUpdates62
