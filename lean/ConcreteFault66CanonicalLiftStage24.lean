import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage24. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage24
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 5761 = some stage24_point := by
  let y : F := 31612462833664128888343434665908900820
  have square : y * y = (5761 : F) ^ 3 -
      95051 * (5761 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 5761 y :=
    ((curve 11279326).equation_iff 5761 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 5761 = some (.some 5761 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 5761 y square minimal onCurve
    _ = some stage24_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage24
