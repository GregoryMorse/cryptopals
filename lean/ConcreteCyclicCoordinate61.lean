import ConcreteChallenge60Base
import ConcreteCurveX61

set_option autoImplicit false

namespace Cryptopals.ConcreteCyclicCoordinate61

open ConcreteCurve

abbrev Scalar := ZMod challenge60Order
abbrev Point := ConcreteCurveX61.Point

instance : NeZero challenge60Order := ⟨by decide⟩

/-- The prime-order base gives a canonical map from residue scalars to the
    actual elliptic-curve subgroup. -/
def scalarPoint (scalar : Scalar) : Point :=
  scalar.val • challenge60BasePoint

private theorem scalar_mod (value : Nat) :
    (value % challenge60Order) • challenge60BasePoint =
      value • challenge60BasePoint := by
  have period := mod_addOrderOf_nsmul challenge60BasePoint value
  rw [challenge60_base_exact_order] at period
  exact period

theorem scalarPoint_zero : scalarPoint 0 = 0 := by
  simp [scalarPoint]

theorem scalarPoint_add (left right : Scalar) :
    scalarPoint (left + right) = scalarPoint left + scalarPoint right := by
  change (left + right).val • challenge60BasePoint =
    left.val • challenge60BasePoint + right.val • challenge60BasePoint
  rw [ZMod.val_add, scalar_mod, add_nsmul]

theorem scalarPoint_neg (scalar : Scalar) :
    scalarPoint (-scalar) = -scalarPoint scalar := by
  have sum : scalarPoint (-scalar) + scalarPoint scalar = 0 := by
    rw [← scalarPoint_add]
    simp [scalarPoint_zero]
  calc
    scalarPoint (-scalar) =
        (scalarPoint (-scalar) + scalarPoint scalar) + -scalarPoint scalar := by
      simp
    _ = -scalarPoint scalar := by rw [sum]; simp

def curveCoordinate (scalar : Scalar) : Option F :=
  ConcreteCurveX61.xCoordinate (scalarPoint scalar)

theorem curveCoordinate_neg (scalar : Scalar) :
    curveCoordinate (-scalar) = curveCoordinate scalar := by
  change ConcreteCurveX61.xCoordinate (scalarPoint (-scalar)) =
    ConcreteCurveX61.xCoordinate (scalarPoint scalar)
  rw [scalarPoint_neg]
  exact ConcreteCurveX61.xCoordinate_neg _

end Cryptopals.ConcreteCyclicCoordinate61
