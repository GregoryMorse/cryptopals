import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage17. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage17
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 4199 = some stage17_point := by
  let y : F := 2998059338023511946318381010067661308
  have square : y * y = (4199 : F) ^ 3 -
      95051 * (4199 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 4199 y :=
    ((curve 11279326).equation_iff 4199 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 4199 = some (.some 4199 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 4199 y square minimal onCurve
    _ = some stage17_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage17
