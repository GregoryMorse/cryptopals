import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage14. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage14
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 2987 = some stage14_point := by
  let y : F := 32124132335060422927857066357986686767
  have square : y * y = (2987 : F) ^ 3 -
      95051 * (2987 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 2987 y :=
    ((curve 11279326).equation_iff 2987 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 2987 = some (.some 2987 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 2987 y square minimal onCurve
    _ = some stage14_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage14
