import SEAElkiesActualVeluLocalNormalized
import SEAElkiesActualVeluXLow

set_option autoImplicit false

/-! The genuine Vélu abscissa begins `z⁻²`, with no terms at exponents
`-1,0,1`, in the actual invariant-parameter Laurent completion. -/
namespace Cryptopals.SEAElkiesActualVeluXLeading

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualWpUnit
open SEAElkiesActualVeluLocalNormalized SEAElkiesActualVeluXLow
open SEAElkiesEvenLaurent SEAVeluPairLocalExpansion
open WeierstrassCurve.Affine

theorem actual_velu_x_leading_four
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (n : ℕ) (low : n < 4) :
    letI := cyclicFintype point d order
    (sourceFunctionFieldLift p d characteristic a b
      (veluX (shortCurve a b) (AddSubgroup.zmultiples point))).coeff
        ((n : ℤ) - 2) =
      if n = 0 then 1 else 0 := by
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  have ⟨h0, h1⟩ := actual_normalized_velu_x_low a b d roots
  have hX := actual_velu_x_normalized_local_series
    p d characteristic a b point order
  dsimp only at hX h0 h1
  have hcoeff := congrArg
    (fun q : LaurentSeries (ZMod p) => q.coeff (n : ℤ)) hX
  rw [HahnSeries.coeff_single_mul] at hcoeff
  simp only [one_mul] at hcoeff
  have h0c : PowerSeries.constantCoeff
      (normalizedVeluX a b U roots) = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using h0
  dsimp only [U] at h0c
  have hright :
      (evenLaurent (ZMod p)
        (normalizedVeluX a b U roots : LaurentSeries (ZMod p))).coeff
          (n : ℤ) = if n = 0 then 1 else 0 := by
    interval_cases n
    · have hh := evenLaurent_coeff_double
        (normalizedVeluX a b U roots : LaurentSeries (ZMod p)) 0
      simp only [PowerSeries.coeff_coe] at hh
      norm_num at hh
      dsimp only [U] at hh
      rw [h0c] at hh
      simpa using hh
    · have hh := evenLaurent_coeff_odd
        (normalizedVeluX a b U roots : LaurentSeries (ZMod p)) 1 (by decide)
      simpa using hh
    · have hh := evenLaurent_coeff_double
        (normalizedVeluX a b U roots : LaurentSeries (ZMod p)) 1
      simp only [PowerSeries.coeff_coe] at hh
      norm_num at hh
      dsimp only [U] at hh
      rw [h1] at hh
      simpa using hh
    · have hh := evenLaurent_coeff_odd
        (normalizedVeluX a b U roots : LaurentSeries (ZMod p)) 3 (by decide)
      simpa using hh
  exact hcoeff.trans hright

end Cryptopals.SEAElkiesActualVeluXLeading
