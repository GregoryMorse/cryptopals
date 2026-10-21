import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage02. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage02
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 214 = some stage02_point := by
  let y : F := 9520684100174141349239202380052399182
  have square : y * y = (214 : F) ^ 3 -
      95051 * (214 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 214 y :=
    ((curve 11279326).equation_iff 214 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 214 = some (.some 214 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 214 y square minimal onCurve
    _ = some stage02_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage02
