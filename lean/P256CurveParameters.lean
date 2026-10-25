import P256FieldPrime
import AffineCanonicalCoordinates

set_option autoImplicit false

/-! Literal parameters from the pinned Go 1.8.1 initP256. The actual
prime field, nonsingular curve and nonidentity generator are proved. -/
namespace Cryptopals.P256CurveParameters

abbrev Field := ZMod P256CarryFault.prime

def order : Nat := 115792089210356248762697446949407573529996955224135760342422259061068512044369
def coefficient : Nat := 41058363725152142129326129780047268409114441015993725554835256314039467401291
def generatorX : Nat := 48439561293906451759052585252797914202762949526041747995844080717082404635286
def generatorY : Nat := 36134250956749795798585127919587881956611106672985015071877198253568414405109

abbrev curve := AffinePointArithmetic.curve (-3 : Field) (coefficient : Field)

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem elliptic : curve.IsElliptic := by
  constructor
  apply isUnit_iff_ne_zero.mpr
  decide +kernel

attribute [instance] elliptic

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def generator : curve.Point :=
  .some (generatorX : Field) (generatorY : Field)
    (curve.equation_iff_nonsingular.mp ((curve.equation_iff _ _).mpr (by decide +kernel)))

theorem generator_nonzero : generator ≠ 0 := by decide

theorem generator_coordinates : AffineCanonicalCoordinates.pointCoordinates P256CarryFault.prime generator =
    some (generatorX, generatorY) := by decide +kernel

theorem coordinates_bounded : generatorX < P256CarryFault.prime ∧ generatorY < P256CarryFault.prime := by decide

theorem order_width : 0 < order ∧ order ≤ P256CarryFault.limbModulus := by decide

end Cryptopals.P256CurveParameters
