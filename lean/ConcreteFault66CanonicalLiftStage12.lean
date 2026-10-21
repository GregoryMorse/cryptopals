import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage12. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage12
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 1739 = some stage12_point := by
  let y : F := 90714747726239719048426649589023559020
  have square : y * y = (1739 : F) ^ 3 -
      95051 * (1739 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 1739 y :=
    ((curve 11279326).equation_iff 1739 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 1739 = some (.some 1739 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 1739 y square minimal onCurve
    _ = some stage12_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage12
