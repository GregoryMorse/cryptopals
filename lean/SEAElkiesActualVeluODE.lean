import SEAElkiesActualVeluShort
import SEAElkiesVeluInvariantDifferentialActual

set_option autoImplicit false

/-! The actual cyclic quotient satisfies the short-curve invariant ODE
in the source function field. Its remaining coefficients are the genuine
quotient coefficients, so local coefficient extraction can now target them. -/
namespace Cryptopals.SEAElkiesActualVeluODE

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualVeluShort
open SEAElkiesVeluInvariantDifferentialActual
open SEAElkiesVeluPair WeierstrassCurve.Affine

set_option linter.style.haveILetI false in
theorem actual_velu_short_ode
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let V := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    let vx := veluX (shortCurve a b) (AddSubgroup.zmultiples point)
    (shortInvariantDerivation a b vx) ^ 2 =
      4 * (vx ^ 3 + algebraMap (ZMod p) (shortCurve a b).FunctionField V.a₄ * vx +
        algebraMap (ZMod p) (shortCurve a b).FunctionField V.a₆) := by
  letI := cyclicFintype point d order
  let V := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
  let vx := veluX (shortCurve a b) (AddSubgroup.zmultiples point)
  let vy := veluY (shortCurve a b) (AddSubgroup.zmultiples point)
  obtain ⟨h1, h2, h3⟩ := actual_velu_curve_is_short
    p d characteristic a b point order
  have heq := (equation_baseChange_iff V vx vy).mp
    (equation_veluX_veluY (shortCurve a b)
      (AddSubgroup.zmultiples point))
  dsimp only [V] at heq
  simp only [h1, h2, h3, map_zero, zero_mul, add_zero] at heq
  have hdiff := short_velu_invariant_differential a b point d order
  dsimp only at hdiff
  calc
    (shortInvariantDerivation a b vx) ^ 2 = (2 * vy) ^ 2 := by
      rw [hdiff]
    _ = 4 * (vx ^ 3 +
        algebraMap (ZMod p) (shortCurve a b).FunctionField V.a₄ * vx +
        algebraMap (ZMod p) (shortCurve a b).FunctionField V.a₆) := by
      rw [← heq]
      ring

end Cryptopals.SEAElkiesActualVeluODE
