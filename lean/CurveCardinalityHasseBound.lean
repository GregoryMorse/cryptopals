module

public import Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point
import TauCeti.AlgebraicGeometry.EllipticCurve.HasseBound

set_option autoImplicit false

/-! Small public mathematical interface to the complete Hasse proof.
The isogeny development stays an implementation dependency. -/
public section

namespace Cryptopals.CurveCardinalityHasseBound

theorem hasse {F : Type*} [Field F] [Finite F]
    (curve : WeierstrassCurve F) [curve.IsElliptic] :
    ((Nat.card curve.toAffine.Point : Int) - ((Nat.card F : Int) + 1)) ^ 2 ≤ 4 * (Nat.card F : Int) :=
  curve.hasse_bound

end Cryptopals.CurveCardinalityHasseBound
