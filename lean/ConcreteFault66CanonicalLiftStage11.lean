import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage11. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage11
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 1641 = some stage11_point := by
  let y : F := 30862768264114040534373125717257308104
  have square : y * y = (1641 : F) ^ 3 -
      95051 * (1641 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 1641 y :=
    ((curve 11279326).equation_iff 1641 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 1641 = some (.some 1641 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 1641 y square minimal onCurve
    _ = some stage11_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage11
