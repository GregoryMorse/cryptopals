import CanonicalRootSource

set_option autoImplicit false

/-! The two source coordinate-key layouts identify exactly the same curve
point. Infinity is tagged separately even from the finite pair (0,0).
The XOR hashes agree, but no hash injectivity or uniformity is assumed. -/
namespace Cryptopals.CanonicalPointKey

open Cryptopals.ConcreteCurve

abbrev Point := (curve 11279326).Point

def pythonKey : Point → Option (Nat × Nat)
  | .zero => none
  | .some x y _ => some (x.val, y.val)

def csharpKey : Point → Bool × Nat × Nat
  | .zero => (true, 0, 0)
  | .some x y _ => (false, x.val, y.val)

theorem python_key_injective : Function.Injective pythonKey := by
  intro left right same
  cases left with
  | zero => cases right <;> simp_all [pythonKey]
  | some x y onCurve =>
      cases right with
      | zero => simp [pythonKey] at same
      | some otherX otherY otherOnCurve =>
          have pair := Option.some.inj same
          have coordinates := Prod.mk.inj pair
          have xSame := ZMod.val_injective _ coordinates.1
          have ySame := ZMod.val_injective _ coordinates.2
          cases xSame
          cases ySame
          rfl

theorem csharp_key_injective : Function.Injective csharpKey := by
  intro left right same
  apply python_key_injective
  cases left <;> cases right <;> simp_all [pythonKey, csharpKey]

theorem key_equalities (left right : Point) :
    (pythonKey left = pythonKey right ↔ left = right) ∧
      (csharpKey left = csharpKey right ↔ left = right) :=
  ⟨python_key_injective.eq_iff, csharp_key_injective.eq_iff⟩

def coordinateHash (x y : Nat) : Nat := x ^^^ (x >>> 61) ^^^ y ^^^ (y >>> 59)

def pythonHash (point : Point) : Nat :=
  match pythonKey point with | none => 0 | some (x, y) => coordinateHash x y

def csharpHash (point : Point) : Nat :=
  if (csharpKey point).1 then 0 else coordinateHash (csharpKey point).2.1 (csharpKey point).2.2

theorem hash_routes_agree (point : Point) : pythonHash point = csharpHash point := by
  cases point <;> rfl

theorem finite_coordinates_bounded (point : Point) (x y : Nat) (finite : pythonKey point = some (x, y)) :
    x < 233970423115425145524320034830162017933 ∧ y < 233970423115425145524320034830162017933 := by
  cases point with
  | zero => simp [pythonKey] at finite
  | some coordinate ordinate onCurve =>
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj finite)
      exact ⟨ZMod.val_lt coordinate, ZMod.val_lt ordinate⟩

end Cryptopals.CanonicalPointKey
