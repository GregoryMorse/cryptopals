import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage06. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage06
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 699 = some stage06_point := by
  let y : F := 113912220106969429616097636123124273573
  have square : y * y = (699 : F) ^ 3 -
      95051 * (699 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 699 y :=
    ((curve 11279326).equation_iff 699 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 699 = some (.some 699 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 699 y square minimal onCurve
    _ = some stage06_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage06
