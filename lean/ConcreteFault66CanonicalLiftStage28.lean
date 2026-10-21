import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage28. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage28
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 6996 = some stage28_point := by
  let y : F := 34623932256366274843306483256042301569
  have square : y * y = (6996 : F) ^ 3 -
      95051 * (6996 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 6996 y :=
    ((curve 11279326).equation_iff 6996 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 6996 = some (.some 6996 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 6996 y square minimal onCurve
    _ = some stage28_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage28
