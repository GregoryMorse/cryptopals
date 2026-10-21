import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage04. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage04
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 514 = some stage04_point := by
  let y : F := 62852037749704428061882476510878740192
  have square : y * y = (514 : F) ^ 3 -
      95051 * (514 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 514 y :=
    ((curve 11279326).equation_iff 514 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 514 = some (.some 514 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 514 y square minimal onCurve
    _ = some stage04_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage04
