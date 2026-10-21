import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage19. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage19
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 4714 = some stage19_point := by
  let y : F := 47397652834771426014741937133314795344
  have square : y * y = (4714 : F) ^ 3 -
      95051 * (4714 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 4714 y :=
    ((curve 11279326).equation_iff 4714 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 4714 = some (.some 4714 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 4714 y square minimal onCurve
    _ = some stage19_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage19
