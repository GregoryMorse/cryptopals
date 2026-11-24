import ConcreteCurve

set_option autoImplicit false

namespace Cryptopals.ConcreteCurveX61

open ConcreteCurve

abbrev Point := (curve 11279326).Point

/-- The point at infinity has no affine x-coordinate. -/
def xCoordinate : Point → Option F
  | .zero => none
  | .some x _ _ => some x

/-- Negation changes the affine y-coordinate but preserves x, including
    the point at infinity. This is the concrete curve used by the entry. -/
theorem xCoordinate_neg (point : Point) :
    xCoordinate (-point) = xCoordinate point := by
  cases point <;> rfl

end Cryptopals.ConcreteCurveX61
