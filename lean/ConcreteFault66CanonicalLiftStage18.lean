import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage18. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage18
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 4559 = some stage18_point := by
  let y : F := 1847824961956126762501194547776748930
  have square : y * y = (4559 : F) ^ 3 -
      95051 * (4559 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 4559 y :=
    ((curve 11279326).equation_iff 4559 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 4559 = some (.some 4559 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 4559 y square minimal onCurve
    _ = some stage18_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage18
