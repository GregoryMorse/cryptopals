import SEAFieldVeluLaurentResidual59
import SEAFieldVeluRegularJacobian59
import SEAElkiesActualZDifferentialPrefix
import SEAVeluDifferentialOrder

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The actual cyclic quotient's finite-parameter differential error
begins at Laurent exponent `2d-2`, beyond all retained even target cells. -/
namespace Cryptopals.SEAFieldVeluResidualOrder59

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluGenericFunctionFieldLift
open SEAFieldVeluLaurentResidual59
open SEAFieldVeluRegularJacobian59
open SEAElkiesActualZDifferentialPrefix
open SEAVeluDifferentialOrder
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

omit [DecidableEq F] in
theorem actual_source_residual_divisible
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) :
    let B := invariantXUnit a b (2 * d + 1) (by omega)
    let C := invariantYUnit a b (2 * d + 1) (by omega)
    (PowerSeries.X : PowerSeries F) ^ (2 * d + 1) ∣
      PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C := by
  dsimp only
  apply PowerSeries.X_pow_dvd_iff.mpr
  intro n hn
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  have hprefix := SEAElkiesActualInvariantDifferential.actual_invariant_differential_prefix
    a b (2 * d + 1) twoNonzero (by omega) denominators n hn
  dsimp only at hprefix
  have heq :
      PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C =
        (PowerSeries.X * PowerSeries.derivative B -
          PowerSeries.C (2 : F) * B) -
          (-(PowerSeries.C (2 : F) * C)) := by
    simp only [map_ofNat]
    ring
  rw [heq, map_sub, hprefix, sub_self]

theorem actual_velu_residual_high_order
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let φ := sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
    ∃ V : PowerSeries F,
      LaurentSeries.derivative F
          (φ (veluX (shortCurve a b) (AddSubgroup.zmultiples point))) -
        2 * φ (veluY (shortCurve a b) (AddSubgroup.zmultiples point)) =
      HahnSeries.single (((2 * d : ℕ) : ℤ) - 2) 1 *
        (V : LaurentSeries F) := by
  letI := cyclicFintype point d order
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C := invariantYUnit a b (2 * d + 1) (by omega)
  let R : PowerSeries F :=
    PowerSeries.X * PowerSeries.derivative B - 2 * B + 2 * C
  have hdiv := SEAFieldVeluResidualOrder59.actual_source_residual_divisible
    d twoNonzero denominators a b
  dsimp only at hdiv
  change (PowerSeries.X : PowerSeries F) ^ (2 * d + 1) ∣ R at hdiv
  obtain ⟨T, hT⟩ := hdiv
  have hsource := normalized_residual B C
  change LaurentSeries.derivative F (sourceX a b (2 * d + 1) (by omega)) -
      2 * sourceY a b (2 * d + 1) (by omega) =
        HahnSeries.single (-3) 1 * (R : LaurentSeries F) at hsource
  obtain ⟨U, hU⟩ := actual_velu_jacobian_regular d a b point
  dsimp only at hU
  have hactual := actual_velu_laurent_differential_residual
    d twoNonzero a b point order
  dsimp only at hactual
  let u : Fin d → F := fun i => Point.xCoord (halfPoint point d i)
  have hmatch :
      (1 - ∑ i : Fin d,
          (2 * (3 *
            (algebraMap F (LaurentSeries F) (u i)) ^ 2 +
              HahnSeries.C a) /
              (sourceX a b (2 * d + 1) (by omega) -
                algebraMap F (LaurentSeries F) (u i)) ^ 2 +
            2 * (4 *
              ((algebraMap F (LaurentSeries F) (u i)) ^ 3 +
                HahnSeries.C a *
                  algebraMap F (LaurentSeries F) (u i) +
                HahnSeries.C b)) /
              (sourceX a b (2 * d + 1) (by omega) -
                algebraMap F (LaurentSeries F) (u i)) ^ 3)) =
        (U : LaurentSeries F) := by
    rw [← hU]
    simp only [LaurentSeries.algebraMap_apply]
    congr 1
    apply Finset.sum_congr rfl
    intro i _
    ring
  rw [hmatch, hsource, hT] at hactual
  refine ⟨T * U, ?_⟩
  exact hactual.trans (regular_factor_preserves_residual_order d T U)

theorem actual_velu_residual_prefix_zero
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (n : ℕ) (within : n < 2 * d + 1) :
    letI := cyclicFintype point d order
    let φ := sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
    (LaurentSeries.derivative F
        (φ (veluX (shortCurve a b) (AddSubgroup.zmultiples point))) -
      2 * φ (veluY (shortCurve a b) (AddSubgroup.zmultiples point))).coeff
        ((n : ℤ) - 3) = 0 := by
  obtain ⟨V, hV⟩ := actual_velu_residual_high_order
    d twoNonzero denominators a b point order
  dsimp only
  rw [hV, HahnSeries.coeff_single_mul, PowerSeries.coeff_coe]
  have hnegative : (n : ℤ) - 3 - (((2 * d : ℕ) : ℤ) - 2) < 0 := by
    omega
  simp
  omega

end Cryptopals.SEAFieldVeluResidualOrder59
