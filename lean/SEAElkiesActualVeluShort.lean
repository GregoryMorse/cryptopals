import SEAElkiesActualVeluNormalizedUnits
import SEAWeierstrassLaurentShort
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Velu.Equation

set_option autoImplicit false
-- The quotient's coefficient expressions require the local cyclic `Fintype`.
set_option linter.style.haveILetI false

/-! The quotient of the actual short curve by the accepted odd cyclic kernel
is itself in short Weierstrass form. This uses the actual Vélu equation and
the actual completed x/y streams, not a proposed candidate equation. -/
namespace Cryptopals.SEAElkiesActualVeluShort

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualWpUnit
open SEAElkiesActualVeluNormalizedUnits
open SEAWeierstrassLaurentShort WeierstrassCurve.Affine

theorem actual_velu_normalized_equation
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let C := SEAElkiesInvariantCurveEquation.invariantYUnit a b
      (2 * d + 1) (by omega)
    let V := SEAElkiesActualVeluYExplicitSum.actualKernelYUnitCorrection
      p d a b point
    ∃ A B : PowerSeries (ZMod p),
      A = SEAElkiesEvenParameter.evenSubstitution
        (SEAVeluPairLocalExpansion.normalizedVeluX a b U roots) ∧
      B = C - PowerSeries.X ^ 4 * V ∧
      (∀ n : ℕ, n < 4 → PowerSeries.coeff n A = if n = 0 then 1 else 0) ∧
      (∀ n : ℕ, n < 4 → PowerSeries.coeff n B = if n = 0 then 1 else 0) ∧
      (HahnSeries.single 2 1 : LaurentSeries (ZMod p)) *
        sourceFunctionFieldLift p d characteristic a b
          (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
        (A : LaurentSeries (ZMod p)) ∧
      B ^ 2 - PowerSeries.C W.a₁ * (PowerSeries.X * (A * B)) -
          PowerSeries.C W.a₃ * (PowerSeries.X ^ 3 * B) =
        A ^ 3 + PowerSeries.C W.a₂ * (PowerSeries.X ^ 2 * A ^ 2) +
          PowerSeries.C W.a₄ * (PowerSeries.X ^ 4 * A) +
          PowerSeries.C W.a₆ * (PowerSeries.X ^ 6 * 1) := by
  letI := cyclicFintype point d order
  let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
  let vx := veluX (shortCurve a b) (AddSubgroup.zmultiples point)
  let vy := veluY (shortCurve a b) (AddSubgroup.zmultiples point)
  let φ := sourceFunctionFieldLift p d characteristic a b
  obtain ⟨A, B, hAeq, hBeq, hA, hB, hx, hy⟩ :=
    actual_velu_normalized_units p d characteristic a b point order
  have hquotient := equation_veluX_veluY
    (shortCurve a b) (AddSubgroup.zmultiples point)
  have heq := (equation_baseChange_iff W vx vy).mp hquotient
  have hm := congrArg φ heq
  simp only [map_add, map_mul, map_pow, AlgHom.commutes] at hm
  have hxz : (((PowerSeries.X : PowerSeries (ZMod p)) :
      LaurentSeries (ZMod p)) ^ 2) * φ vx =
      (A : LaurentSeries (ZMod p)) := by
    simpa [vx, φ, PowerSeries.coe_X, HahnSeries.single_pow] using hx
  have hyz : (((PowerSeries.X : PowerSeries (ZMod p)) :
      LaurentSeries (ZMod p)) ^ 3) * φ vy =
      -(B : LaurentSeries (ZMod p)) := by
    simpa [vy, φ, PowerSeries.coe_X, HahnSeries.single_pow] using hy
  exact ⟨A, B, hAeq, hBeq, hA, hB, hx,
    normalized_laurent_equation A B (φ vx) (φ vy)
      W.a₁ W.a₂ W.a₃ W.a₄ W.a₆ hxz hyz hm⟩

theorem actual_velu_curve_is_short
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    W.a₁ = 0 ∧ W.a₂ = 0 ∧ W.a₃ = 0 := by
  obtain ⟨A, B, _, _, hA, hB, _, heq⟩ :=
    actual_velu_normalized_equation p d characteristic a b point order
  exact SEAWeierstrassLowCoefficients.normalized_equation_forces_short
    A B hA hB _ _ _ _ _ heq

end Cryptopals.SEAElkiesActualVeluShort
