import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage03. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage03
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 294 = some stage03_point := by
  let y : F := 68264502847291960447521104317784710412
  have square : y * y = (294 : F) ^ 3 -
      95051 * (294 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 294 y :=
    ((curve 11279326).equation_iff 294 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 294 = some (.some 294 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 294 y square minimal onCurve
    _ = some stage03_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage03
