import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage27. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage27
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 6611 = some stage27_point := by
  let y : F := 112146486801370250203837785999199224238
  have square : y * y = (6611 : F) ^ 3 -
      95051 * (6611 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 6611 y :=
    ((curve 11279326).equation_iff 6611 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 6611 = some (.some 6611 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 6611 y square minimal onCurve
    _ = some stage27_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage27
