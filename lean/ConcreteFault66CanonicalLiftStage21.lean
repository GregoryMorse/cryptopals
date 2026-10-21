import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage21. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage21
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 5037 = some stage21_point := by
  let y : F := 63444893036029089067263150412624774640
  have square : y * y = (5037 : F) ^ 3 -
      95051 * (5037 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 5037 y :=
    ((curve 11279326).equation_iff 5037 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 5037 = some (.some 5037 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 5037 y square minimal onCurve
    _ = some stage21_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage21
