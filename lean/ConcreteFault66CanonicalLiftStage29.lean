import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage29. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage29
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 7134 = some stage29_point := by
  let y : F := 98187914299728030806756524692545689243
  have square : y * y = (7134 : F) ^ 3 -
      95051 * (7134 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 7134 y :=
    ((curve 11279326).equation_iff 7134 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 7134 = some (.some 7134 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 7134 y square minimal onCurve
    _ = some stage29_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage29
