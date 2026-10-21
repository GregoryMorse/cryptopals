import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage10. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage10
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 1349 = some stage10_point := by
  let y : F := 39213690612548407342311310952000912128
  have square : y * y = (1349 : F) ^ 3 -
      95051 * (1349 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 1349 y :=
    ((curve 11279326).equation_iff 1349 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 1349 = some (.some 1349 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 1349 y square minimal onCurve
    _ = some stage10_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage10
