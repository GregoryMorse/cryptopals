import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage13. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage13
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 2372 = some stage13_point := by
  let y : F := 49225595257489521245640729747019470057
  have square : y * y = (2372 : F) ^ 3 -
      95051 * (2372 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 2372 y :=
    ((curve 11279326).equation_iff 2372 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 2372 = some (.some 2372 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 2372 y square minimal onCurve
    _ = some stage13_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage13
