import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage20. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage20
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 4879 = some stage20_point := by
  let y : F := 60452886011860034053691929431740691243
  have square : y * y = (4879 : F) ^ 3 -
      95051 * (4879 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 4879 y :=
    ((curve 11279326).equation_iff 4879 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 4879 = some (.some 4879 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 4879 y square minimal onCurve
    _ = some stage20_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage20
