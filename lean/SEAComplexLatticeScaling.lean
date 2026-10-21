import SEAComplexLatticeEisenstein
import Mathlib.Tactic

set_option autoImplicit false

/-! A coordinatewise homothety of period lattices scales every convergent
Eisenstein sum by the expected weight. The equivalences and theorems remain
valid for `tsum` without a separate convergence premise. -/
namespace Cryptopals.SEAComplexLatticeScaling

open SEAComplexLatticeEisenstein

theorem G_scale_of_coordinate_map (source target : PeriodPair)
    (factor : ℂ) (factor_nonzero : factor ≠ 0)
    (coordinates : ∀ v : Fin 2 → ℤ,
      ((integerPairEquiv target v : target.lattice) : ℂ) =
        factor * ((integerPairEquiv source v : source.lattice) : ℂ))
    (k : ℕ) :
    source.G k = factor ^ k * target.G k := by
  rw [PeriodPair.G, PeriodPair.G,
    ← (integerPairEquiv source).tsum_eq,
    ← (integerPairEquiv target).tsum_eq,
    ← tsum_mul_left]
  apply tsum_congr
  intro v
  rw [coordinates v]
  simp only [mul_pow, mul_inv_rev]
  have nonzero : factor ^ k ≠ 0 := pow_ne_zero k factor_nonzero
  calc
    _ = (↑(integerPairEquiv source v) ^ k)⁻¹ *
          (factor ^ k * (factor ^ k)⁻¹) := by simp [nonzero]
    _ = _ := by ring

end Cryptopals.SEAComplexLatticeScaling
