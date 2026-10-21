import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage23. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage23
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 5646 = some stage23_point := by
  let y : F := 79570678482734711603669121699923679962
  have square : y * y = (5646 : F) ^ 3 -
      95051 * (5646 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 5646 y :=
    ((curve 11279326).equation_iff 5646 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 5646 = some (.some 5646 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 5646 y square minimal onCurve
    _ = some stage23_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage23
