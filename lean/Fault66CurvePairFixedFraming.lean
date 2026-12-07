import Fault66FixedPairFraming
import Fault66FullWidthSourceEncoding

set_option autoImplicit false

/-! Lift the fixed-width encoding theorem to the challenge's actual curve
points, including the point at infinity. -/
namespace Cryptopals.Fault66CurvePairFixedFraming

open Cryptopals.Fault66FixedPairFraming

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point

private theorem coordinate_bound (value : Cryptopals.ConcreteCurve.F) :
    value.val < 256 ^ 16 := by
  have power : 256 ^ 16 = 2 ^ 128 := by decide
  rw [power]
  exact Cryptopals.Fault66FullWidthSourceEncoding.field_coordinate_at_most_128_bits value

def pointRecord : Point → EncodedPoint
  | .zero => none
  | .some x y _ => some (⟨x.val, coordinate_bound x⟩,
      ⟨y.val, coordinate_bound y⟩)

theorem point_record_injective : Function.Injective pointRecord := by
  intro left right same
  cases left with
  | zero => cases right <;> simp_all [pointRecord]
  | some x y onCurve =>
      cases right with
      | zero => simp [pointRecord] at same
      | some otherX otherY otherOnCurve =>
          have pair := Option.some.inj same
          have coordinates := Prod.mk.inj pair
          have xValues : x.val = otherX.val :=
            congrArg (fun z : Coordinate => z.val) coordinates.1
          have yValues : y.val = otherY.val :=
            congrArg (fun z : Coordinate => z.val) coordinates.2
          have xSame : x = otherX :=
            ZMod.val_injective _ xValues
          have ySame : y = otherY :=
            ZMod.val_injective _ yValues
          cases xSame
          cases ySame
          rfl

def curvePairDigits (pair : Point × Point) : List Nat :=
  pairDigits (pointRecord pair.1, pointRecord pair.2)

theorem curve_pair_digits_length (pair : Point × Point) :
    (curvePairDigits pair).length = 66 :=
  pair_digits_length _

theorem curve_pair_digits_injective : Function.Injective curvePairDigits := by
  intro first second equal
  have records := pair_digits_injective equal
  exact Prod.ext (point_record_injective (congrArg Prod.fst records))
    (point_record_injective (congrArg Prod.snd records))

end Cryptopals.Fault66CurvePairFixedFraming
