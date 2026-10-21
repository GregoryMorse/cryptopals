import SEAVeluGenericActualNormalizedUnits
import SEAWeierstrassLaurentShort
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Velu.Equation

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The genuine odd cyclic Vélu quotient over an arbitrary extension field
is short. This follows from its own equation and the actual local x/y
streams, with no candidate target equation supplied as a premise. -/
namespace Cryptopals.SEAVeluGenericActualShort

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluGenericFunctionFieldLift
open SEAVeluGenericActualNormalizedUnits
open SEAElkiesActualWpUnit SEAElkiesInvariantCurveEquation
open SEAWeierstrassLaurentShort WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

theorem actual_velu_normalized_equation_at_limit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0)
    (limit : Nat) (positive : 1 ≤ limit) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    let U := actualWpUnit a b limit positive
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let C := invariantYUnit a b limit positive
    let V := SEAVeluGenericActualYSum.actualKernelYUnitCorrectionAtLimit
      a b point d limit positive
    ∃ A B : PowerSeries F,
      A = SEAElkiesEvenParameter.evenSubstitution
        (SEAVeluPairLocalExpansion.normalizedVeluX a b U roots) ∧
      B = C - PowerSeries.X ^ 4 * V ∧
      (∀ n : Nat, n < 4 → PowerSeries.coeff n A = if n = 0 then 1 else 0) ∧
      (∀ n : Nat, n < 4 → PowerSeries.coeff n B = if n = 0 then 1 else 0) ∧
      (HahnSeries.single 2 1 : LaurentSeries F) *
        sourceFunctionFieldLift a b limit twoNonzero positive
          (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
        (A : LaurentSeries F) ∧
      B ^ 2 - PowerSeries.C W.a₁ * (PowerSeries.X * (A * B)) -
          PowerSeries.C W.a₃ * (PowerSeries.X ^ 3 * B) =
        A ^ 3 + PowerSeries.C W.a₂ * (PowerSeries.X ^ 2 * A ^ 2) +
          PowerSeries.C W.a₄ * (PowerSeries.X ^ 4 * A) +
          PowerSeries.C W.a₆ * (PowerSeries.X ^ 6 * 1) := by
  letI := cyclicFintype point d order
  let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
  let vx := veluX (shortCurve a b) (AddSubgroup.zmultiples point)
  let vy := veluY (shortCurve a b) (AddSubgroup.zmultiples point)
  let phi := sourceFunctionFieldLift a b limit twoNonzero positive
  obtain ⟨A, B, hAeq, hBeq, hA, hB, hx, hy⟩ :=
    actual_velu_normalized_units_at_limit a b point d order twoNonzero limit positive
  have hquotient := equation_veluX_veluY
    (shortCurve a b) (AddSubgroup.zmultiples point)
  have heq := (equation_baseChange_iff W vx vy).mp hquotient
  have hm := congrArg phi heq
  simp only [map_add, map_mul, map_pow, AlgHom.commutes] at hm
  have hxz : (((PowerSeries.X : PowerSeries F) :
      LaurentSeries F) ^ 2) * phi vx =
      (A : LaurentSeries F) := by
    simpa [vx, phi, PowerSeries.coe_X, HahnSeries.single_pow] using hx
  have hyz : (((PowerSeries.X : PowerSeries F) :
      LaurentSeries F) ^ 3) * phi vy =
      -(B : LaurentSeries F) := by
    simpa [vy, phi, PowerSeries.coe_X, HahnSeries.single_pow] using hy
  exact ⟨A, B, hAeq, hBeq, hA, hB, hx,
    normalized_laurent_equation A B (phi vx) (phi vy)
      W.a₁ W.a₂ W.a₃ W.a₄ W.a₆ hxz hyz hm⟩

theorem actual_velu_normalized_equation
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let C := invariantYUnit a b (2 * d + 1) (by omega)
    let V := SEAVeluGenericActualYSum.actualKernelYUnitCorrection
      a b point d
    ∃ A B : PowerSeries F,
      A = SEAElkiesEvenParameter.evenSubstitution
        (SEAVeluPairLocalExpansion.normalizedVeluX a b U roots) ∧
      B = C - PowerSeries.X ^ 4 * V ∧
      (∀ n : Nat, n < 4 → PowerSeries.coeff n A = if n = 0 then 1 else 0) ∧
      (∀ n : Nat, n < 4 → PowerSeries.coeff n B = if n = 0 then 1 else 0) ∧
      (HahnSeries.single 2 1 : LaurentSeries F) *
        sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
          (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
        (A : LaurentSeries F) ∧
      B ^ 2 - PowerSeries.C W.a₁ * (PowerSeries.X * (A * B)) -
          PowerSeries.C W.a₃ * (PowerSeries.X ^ 3 * B) =
        A ^ 3 + PowerSeries.C W.a₂ * (PowerSeries.X ^ 2 * A ^ 2) +
          PowerSeries.C W.a₄ * (PowerSeries.X ^ 4 * A) +
          PowerSeries.C W.a₆ * (PowerSeries.X ^ 6 * 1) := by
  exact actual_velu_normalized_equation_at_limit a b point d order twoNonzero
    (2 * d + 1) (by omega)

theorem actual_velu_curve_is_short_at_limit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0)
    (limit : Nat) (positive : 1 ≤ limit) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    W.a₁ = 0 ∧ W.a₂ = 0 ∧ W.a₃ = 0 := by
  obtain ⟨A, B, _, _, hA, hB, _, heq⟩ :=
    actual_velu_normalized_equation_at_limit a b point d order twoNonzero limit positive
  exact SEAWeierstrassLowCoefficients.normalized_equation_forces_short
    A B hA hB _ _ _ _ _ heq

theorem actual_velu_curve_is_short
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    W.a₁ = 0 ∧ W.a₂ = 0 ∧ W.a₃ = 0 := by
  exact actual_velu_curve_is_short_at_limit a b point d order twoNonzero
    (2 * d + 1) (by omega)

end Cryptopals.SEAVeluGenericActualShort
