import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage22. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage22
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 5541 = some stage22_point := by
  let y : F := 59832447580051438062773374671318188536
  have square : y * y = (5541 : F) ^ 3 -
      95051 * (5541 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 5541 y :=
    ((curve 11279326).equation_iff 5541 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 5541 = some (.some 5541 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 5541 y square minimal onCurve
    _ = some stage22_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage22
