import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage01. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage01
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 72 = some stage01_point := by
  let y : F := 42373799633863651820323971725424853360
  have square : y * y = (72 : F) ^ 3 -
      95051 * (72 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 72 y :=
    ((curve 11279326).equation_iff 72 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 72 = some (.some 72 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 72 y square minimal onCurve
    _ = some stage01_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage01
