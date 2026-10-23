import SEAFieldVeluEvenOde59
import SEAElkiesHostTargetCells
import SEAElkiesActualVeluXLow

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The actual short-curve and cyclic-quotient streams agree with the
functional-array ODE in any field with the required small integers
invertible. This includes complex points and geometric extension points;
neither a proposed curve order nor a proposed target stream is supplied. -/
namespace Cryptopals.SEAFieldHostOde59

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualWpUnit SEAElkiesWpHostBridge
open SEAElkiesEvenOde SEAElkiesOdeUniqueness
open SEAElkiesOdeManualSeries SEAElkiesOdeArrayModel
open SEAElkiesHostTargetCells SEAVeluPairLocalExpansion
open SEAElkiesActualVeluXLow WeierstrassCurve.Affine

variable {F : Type*} [Field F]

theorem actual_ode_prefix_unique
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ n, 0 < n → n ≤ 2 * d + 1 → (n : F) ≠ 0)
    (a b : F) (V : PowerSeries F)
    (constantV : PowerSeries.coeff 0 V = 1)
    (odeV : ∀ n ≤ d,
      PowerSeries.coeff n ((evenOdeDerivative V) ^ 2) =
        PowerSeries.coeff n
          (V ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * V +
            PowerSeries.C b * PowerSeries.X ^ 3)) :
    ∀ n ≤ d, PowerSeries.coeff n V =
      PowerSeries.coeff n (actualWpUnit a b (2 * d + 1) (by omega)) := by
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  have h0 : PowerSeries.coeff 0 U = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b (2 * d + 1) (by omega)
  apply ode_prefix_unique V U a b d
    (fun n hn => denominators (2 * n + 1) (by omega) (by omega))
    constantV h0 odeV
  intro n hn
  exact actual_even_ode_prefix a b (2 * d + 1) twoNonzero (by omega)
    (fun i hi => denominators (i + 1) (by omega) (by omega)) n (by omega)

theorem manual_series_matches_actual
    (d : Nat) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ n, 0 < n → n ≤ 2 * d + 1 → (n : F) ≠ 0)
    (a b : F) :
    ∀ n ≤ d, PowerSeries.coeff n (manualSeries a b d) =
      PowerSeries.coeff n (actualWpUnit a b (2 * d + 1) (by omega)) := by
  apply actual_ode_prefix_unique d twoNonzero denominators a b
    (manualSeries a b d) (manual_series_constant a b d)
  intro n hn
  exact sub_eq_zero.mp (manual_series_ode_prefix a b d
    (fun k _ hk => denominators (2 * k + 1) (by omega) (by omega)) n hn)

theorem host_curve_coefficient_eq_actual
    (d : Nat) (positive : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ n, 0 < n → n ≤ 2 * d + 1 → (n : F) ≠ 0)
    (a b : F) (k : Nat) (within : k < d) :
    hostCurveCoefficient a b d k =
      actualSourceCoefficients a b (2 * d + 1) (by omega) k := by
  unfold hostCurveCoefficient actualSourceCoefficients
  rw [host_rows_refine_manual_series]
  have hdegree : d - 1 + 1 = d := by omega
  rw [hdegree]
  exact manual_series_matches_actual d twoNonzero denominators a b (k + 1) (by omega)

theorem actual_quotient_host_target_cells
    [DecidableEq F]
    (d : Nat) (positive : 0 < d) (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ n, 0 < n → n ≤ 2 * d + 1 → (n : F) ≠ 0)
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let Q := normalizedVeluX a b U roots
    ∀ k < d, hostCurveCoefficient W.a₄ W.a₆ d k =
      PowerSeries.coeff (k + 1) Q := by
  letI := cyclicFintype point d order
  let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  let Q := normalizedVeluX a b U roots
  have hconst : PowerSeries.coeff 0 Q = 1 :=
    (actual_normalized_velu_x_low a b d roots).1
  have hode := SEAFieldVeluEvenOde59.actual_velu_even_ode_prefix
    d twoNonzero (fun i hi => denominators (i + 1) (by omega) (by omega))
      a b point order
  have heq := actual_ode_prefix_unique d twoNonzero denominators
    W.a₄ W.a₆ Q hconst hode
  dsimp only
  intro k hk
  rw [host_curve_coefficient_eq_actual d positive twoNonzero denominators
    W.a₄ W.a₆ k hk]
  exact (heq (k + 1) (by omega)).symm

end Cryptopals.SEAFieldHostOde59
