import SEAElkiesActualVeluLocalNormalized
import SEAElkiesActualQuotientCells

set_option autoImplicit false

/-! Every even coefficient of the actual Vélu x-pullback is exactly the
corresponding normalized finite host-parameter power-series cell. -/
namespace Cryptopals.SEAElkiesActualVeluLocalCells

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualQuotientCells
open SEAElkiesActualWpUnit SEAElkiesActualVeluLocalNormalized
open SEAElkiesEvenLaurent SEAVeluPairLocalExpansion
open WeierstrassCurve.Affine

theorem actual_quotient_cell_eq_local
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) (k : ℕ) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    actualQuotientCoefficients p d characteristic a b point order k =
      PowerSeries.coeff (k + 1) (normalizedVeluX a b U roots) := by
  dsimp only
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  have h := actual_velu_x_normalized_local_series
    p d characteristic a b point order
  dsimp only at h
  have hcoeff := congrArg
    (fun S : LaurentSeries (ZMod p) =>
      S.coeff ((2 * (k + 1) : ℕ) : ℤ)) h
  rw [HahnSeries.coeff_single_mul, one_mul] at hcoeff
  have hindex : (((2 * (k + 1) : ℕ) : ℤ) - 2) =
      ((2 * k : ℕ) : ℤ) := by omega
  rw [hindex] at hcoeff
  have hdouble : ((2 * (k + 1) : ℕ) : ℤ) =
      2 * ((k + 1 : ℕ) : ℤ) := by omega
  rw [hdouble, evenLaurent_coeff_double,
    LaurentSeries.coeff_coe_powerSeries] at hcoeff
  unfold actualQuotientCoefficients
  exact hcoeff

end Cryptopals.SEAElkiesActualVeluLocalCells
