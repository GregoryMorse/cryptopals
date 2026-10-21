import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage26. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage26
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 6144 = some stage26_point := by
  let y : F := 68921802643072692157329827805821207394
  have square : y * y = (6144 : F) ^ 3 -
      95051 * (6144 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 6144 y :=
    ((curve 11279326).equation_iff 6144 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 6144 = some (.some 6144 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 6144 y square minimal onCurve
    _ = some stage26_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage26
