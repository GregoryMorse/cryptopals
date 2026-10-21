import SEAVeluGenericActualLift
import SEAVeluEvenLocalTransport
import SEAVeluLaurentPairTransport

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The actual extension-field cyclic Vélu x-coordinate is the even
substitution of the finite rational host series. After clearing its pole,
its normalized stream is the already-proved generic pair sum. -/
namespace Cryptopals.SEAVeluGenericActualLocalX

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluGenericFunctionFieldLift SEAVeluGenericActualLift
open SEAVeluGenericZTranscendence SEAElkiesEvenLaurent
open SEAElkiesActualWpUnit SEAVeluLaurentPairTransport
open SEAVeluEvenLocalTransport SEAVeluPairLocalExpansion
open WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

theorem actual_velu_x_is_even_local_rational_at_limit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0)
    (limit : Nat) (positive : 1 ≤ limit) :
    let U := actualWpUnit a b limit positive
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    letI := cyclicFintype point d order
    sourceFunctionFieldLift a b limit twoNonzero positive
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      evenLaurent F (rationalVeluX a b U roots) := by
  dsimp only
  let U := actualWpUnit a b limit positive
  let roots : Fin d → F :=
    fun i => Point.xCoord (halfPoint point d i)
  let _ := cyclicFintype point d order
  have hsource : sourceX a b limit positive =
      evenLaurent F
        (HahnSeries.single (-1) 1 *
          (U : LaurentSeries F)) :=
    generic_source_z_x_eq_even_laurent a b limit
      twoNonzero positive
  have hactual := actual_velu_x_laurent_rational_sum_at_limit
    a b point d order twoNonzero limit positive
  dsimp only at hactual
  simp only [LaurentSeries.algebraMap_apply] at hactual
  have hlocal := even_rational_velu_x_finset a b U d roots
    (sourceX a b limit positive) hsource
  exact hactual.trans hlocal.symm

theorem actual_velu_x_is_even_local_rational
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    letI := cyclicFintype point d order
    sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      evenLaurent F (rationalVeluX a b U roots) := by
  exact actual_velu_x_is_even_local_rational_at_limit a b point d order twoNonzero
    (2 * d + 1) (by omega)

theorem actual_velu_x_normalized_local_series_at_limit
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0)
    (limit : Nat) (positive : 1 ≤ limit) :
    let U := actualWpUnit a b limit positive
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    letI := cyclicFintype point d order
    (HahnSeries.single 2 1 : LaurentSeries F) *
      sourceFunctionFieldLift a b limit twoNonzero positive
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      evenLaurent F
        (normalizedVeluX a b U roots : LaurentSeries F) := by
  dsimp only
  let U := actualWpUnit a b limit positive
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  have hzero : PowerSeries.coeff 0 U = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b limit positive
  have hlocal := rational_velu_x_eq_local_series a b U hzero roots
  have hactual := actual_velu_x_is_even_local_rational_at_limit
    a b point d order twoNonzero limit positive
  dsimp only at hactual
  have hmapped := congrArg (evenLaurent F) hlocal
  rw [map_mul, evenLaurent_single, ← hactual] at hmapped
  simpa only [mul_one] using hmapped

theorem actual_velu_x_normalized_local_series
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    (twoNonzero : (2 : F) ≠ 0) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    letI := cyclicFintype point d order
    (HahnSeries.single 2 1 : LaurentSeries F) *
      sourceFunctionFieldLift a b (2 * d + 1) twoNonzero (by omega)
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      evenLaurent F
        (normalizedVeluX a b U roots : LaurentSeries F) := by
  exact actual_velu_x_normalized_local_series_at_limit a b point d order twoNonzero
    (2 * d + 1) (by omega)

end Cryptopals.SEAVeluGenericActualLocalX
