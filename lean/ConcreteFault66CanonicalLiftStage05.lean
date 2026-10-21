import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage05. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage05
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 673 = some stage05_point := by
  let y : F := 79793168476538374656284760274289572190
  have square : y * y = (673 : F) ^ 3 -
      95051 * (673 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 673 y :=
    ((curve 11279326).equation_iff 673 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 673 = some (.some 673 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 673 y square minimal onCurve
    _ = some stage05_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage05
