import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage16. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage16
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 4185 = some stage16_point := by
  let y : F := 99081351199398618187219404922200970916
  have square : y * y = (4185 : F) ^ 3 -
      95051 * (4185 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 4185 y :=
    ((curve 11279326).equation_iff 4185 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 4185 = some (.some 4185 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 4185 y square minimal onCurve
    _ = some stage16_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage16
