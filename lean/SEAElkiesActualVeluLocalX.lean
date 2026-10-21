import SEAVeluEvenLocalTransport
import SEAElkiesActualVeluLift
import SEAElkiesActualZTranscendence

set_option autoImplicit false

/-! The actual cyclic Vélu x-pullback is the even embedding of the exact
finite rational series in the host parameter `t=z²`. -/
namespace Cryptopals.SEAElkiesActualVeluLocalX

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualVeluLift
open SEAElkiesActualZTranscendence SEAElkiesEvenLaurent
open SEAElkiesActualWpUnit SEAVeluLaurentPairTransport
open SEAVeluEvenLocalTransport WeierstrassCurve.Affine

theorem actual_velu_x_is_even_local_rational
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    letI := cyclicFintype point d order
    sourceFunctionFieldLift p d characteristic a b
        (veluX (shortCurve a b) (AddSubgroup.zmultiples point)) =
      evenLaurent (ZMod p) (rationalVeluX a b U roots) := by
  dsimp only
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let roots : Fin d → ZMod p :=
    fun i => Point.xCoord (halfPoint point d i)
  let _ := cyclicFintype point d order
  have hsource : sourceX p d a b =
      evenLaurent (ZMod p)
        (HahnSeries.single (-1) 1 *
          (U : LaurentSeries (ZMod p))) :=
    actual_source_z_x_eq_even_laurent p d characteristic a b
  have hactual := actual_velu_x_laurent_rational_sum
    p d characteristic a b point order
  dsimp only at hactual
  simp only [LaurentSeries.algebraMap_apply] at hactual
  have hlocal := even_rational_velu_x_finset a b U d roots
    (sourceX p d a b) hsource
  exact hactual.trans hlocal.symm

end Cryptopals.SEAElkiesActualVeluLocalX
