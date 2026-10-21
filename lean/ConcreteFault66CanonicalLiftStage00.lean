import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage00. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage00
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 17 = some stage00_point := by
  let y : F := 12781308504473309274442891225065794612
  have square : y * y = (17 : F) ^ 3 -
      95051 * (17 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 17 y :=
    ((curve 11279326).equation_iff 17 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 17 = some (.some 17 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 17 y square minimal onCurve
    _ = some stage00_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage00
