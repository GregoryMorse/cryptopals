import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage25. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage25
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 5773 = some stage25_point := by
  let y : F := 16744752961058108650664350043041115032
  have square : y * y = (5773 : F) ^ 3 -
      95051 * (5773 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 5773 y :=
    ((curve 11279326).equation_iff 5773 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 5773 = some (.some 5773 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 5773 y square minimal onCurve
    _ = some stage25_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage25
