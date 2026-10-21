import SEAElkiesActualVeluLocalX

set_option autoImplicit false

/-! Multiply the actual Vélu x-pullback by `z²` to obtain the exact
normalized host-parameter power series. -/
namespace Cryptopals.SEAElkiesActualVeluLocalNormalized

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualWpUnit
open SEAElkiesEvenLaurent SEAElkiesActualVeluLocalX
open SEAVeluLaurentPairTransport SEAVeluPairLocalExpansion
open WeierstrassCurve.Affine

theorem actual_velu_x_normalized_local_series
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    letI := cyclicFintype point d order
    (HahnSeries.single 2 1 : LaurentSeries (ZMod p)) *
      sourceFunctionFieldLift p d characteristic a b
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      evenLaurent (ZMod p)
        (normalizedVeluX a b U roots : LaurentSeries (ZMod p)) := by
  dsimp only
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  have hzero : PowerSeries.coeff 0 U = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b (2 * d + 1) (by omega)
  have hlocal := rational_velu_x_eq_local_series a b U hzero roots
  have hactual := actual_velu_x_is_even_local_rational
    p d characteristic a b point order
  dsimp only at hactual
  have hmapped := congrArg (evenLaurent (ZMod p)) hlocal
  rw [map_mul, evenLaurent_single, ← hactual] at hmapped
  simpa only [mul_one] using hmapped

end Cryptopals.SEAElkiesActualVeluLocalNormalized
