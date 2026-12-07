import Mathlib.Data.Nat.Digits.Lemmas

set_option autoImplicit false

/-! A fixed-width, tagged mathematical encoding for a pair of curve points.
The host can adopt these 16-byte coordinate values without changing its
existing fixed-source receipt, which uses the old variable-width encoding. -/
namespace Cryptopals.Fault66FixedPairFraming

abbrev Coordinate := Fin (256 ^ 16)
abbrev EncodedPoint := Option (Coordinate × Coordinate)

def coordinateDigits (value : Coordinate) : List Nat :=
  (Nat.digitsAppend 256 16 value.val).reverse

theorem coordinate_digits_length (value : Coordinate) :
    (coordinateDigits value).length = 16 := by
  simp [coordinateDigits, Nat.length_digitsAppend (by decide) 16 value.isLt]

theorem coordinate_digits_injective : Function.Injective coordinateDigits := by
  intro first second equal
  have same := congrArg List.reverse equal
  simp only [coordinateDigits, List.reverse_reverse] at same
  have decoded := congrArg (Nat.ofDigits 256) same
  have decode (value : Coordinate) :
      Nat.ofDigits 256 (Nat.digitsAppend 256 16 value.val) = value.val :=
    (Nat.setInvOn_digitsAppend_ofDigits (by decide) 16).2 value.isLt
  rw [decode first, decode second] at decoded
  exact Fin.ext decoded

def pointDigits : EncodedPoint → List Nat
  | none => List.replicate 33 0
  | some (x, y) => 4 :: (coordinateDigits x ++ coordinateDigits y)

theorem point_digits_length (point : EncodedPoint) :
    (pointDigits point).length = 33 := by
  cases point with
  | none => simp [pointDigits]
  | some coordinates =>
      rcases coordinates with ⟨x, y⟩
      simp [pointDigits, coordinate_digits_length]

theorem point_digits_injective : Function.Injective pointDigits := by
  intro first second equal
  cases first with
  | none =>
      cases second with
      | none => rfl
      | some coordinates =>
          rcases coordinates with ⟨x, y⟩
          simp [pointDigits] at equal
  | some firstCoordinates =>
      rcases firstCoordinates with ⟨firstX, firstY⟩
      cases second with
      | none => simp [pointDigits] at equal
      | some secondCoordinates =>
          rcases secondCoordinates with ⟨secondX, secondY⟩
          have tails :
              coordinateDigits firstX ++ coordinateDigits firstY =
                coordinateDigits secondX ++ coordinateDigits secondY := by
            exact List.tail_eq_of_cons_eq equal
          obtain ⟨xEqual, yEqual⟩ := List.append_inj tails
            (by rw [coordinate_digits_length, coordinate_digits_length])
          have x := coordinate_digits_injective xEqual
          have y := coordinate_digits_injective yEqual
          simp [x, y]

def pairDigits (pair : EncodedPoint × EncodedPoint) : List Nat :=
  pointDigits pair.1 ++ pointDigits pair.2

theorem pair_digits_length (pair : EncodedPoint × EncodedPoint) :
    (pairDigits pair).length = 66 := by
  simp [pairDigits, point_digits_length]

theorem pair_digits_injective : Function.Injective pairDigits := by
  intro first second equal
  have joined :
      pointDigits first.1 ++ pointDigits first.2 =
        pointDigits second.1 ++ pointDigits second.2 := equal
  obtain ⟨leftEqual, rightEqual⟩ := List.append_inj joined
    (by rw [point_digits_length, point_digits_length])
  exact Prod.ext (point_digits_injective leftEqual)
    (point_digits_injective rightEqual)

end Cryptopals.Fault66FixedPairFraming
