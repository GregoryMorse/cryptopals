import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage09. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage09
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 1079 = some stage09_point := by
  let y : F := 116552464251503066789390998756566081213
  have square : y * y = (1079 : F) ^ 3 -
      95051 * (1079 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 1079 y :=
    ((curve 11279326).equation_iff 1079 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 1079 = some (.some 1079 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 1079 y square minimal onCurve
    _ = some stage09_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage09
