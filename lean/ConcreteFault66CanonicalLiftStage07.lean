import Fault66CanonicalPoint
import ConcreteFault66CurveProbe

/-! Canonical point-lift certificate for stage07. -/
namespace Cryptopals.ConcreteFault66CanonicalLiftStage07
open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem lift : canonicalPointFromX 771 = some stage07_point := by
  let y : F := 64658136936289721770517274782500195553
  have square : y * y = (771 : F) ^ 3 -
      95051 * (771 : F) + 11279326 := by
    decide +kernel
  have minimal : y.val ≤ (-y).val := by decide
  have onCurve : (curve 11279326).Equation 771 y :=
    ((curve 11279326).equation_iff 771 y).mpr (by decide +kernel)
  calc
    canonicalPointFromX 771 = some (.some 771 y
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) :=
      canonical_point_from_x_of_square 771 y square minimal onCurve
    _ = some stage07_point := by rfl

end Cryptopals.ConcreteFault66CanonicalLiftStage07
