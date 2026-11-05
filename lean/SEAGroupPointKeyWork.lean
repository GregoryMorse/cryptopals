import SEAGroupArithmeticWork

set_option autoImplicit false
set_option Elab.async false

/-! Generic full-point keys and paid comparisons. Infinity is tagged and
cannot collide semantically with finite (0,0); no hash law is assumed. -/
namespace Cryptopals.SEAGroupPointKeyWork

open AffinePointArithmetic SchoofCrtStepWork

def pythonKey (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (point : (curve a b).Point) : Option (Nat × Nat) :=
  AffineCanonicalCoordinates.pointCoordinates p point

def csharpKey (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (point : (curve a b).Point) : Bool × Nat × Nat :=
  match pythonKey p point with
  | none => (true, 0, 0)
  | some (x, y) => (false, x, y)

def decode (key : Bool × Nat × Nat) : Option (Nat × Nat) := if key.1 then none else some key.2

theorem decode_csharp (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (point : (curve a b).Point) :
    decode (csharpKey p point) = pythonKey p point := by
  cases point <;> rfl

theorem python_injective (p : Nat) [Fact (Nat.Prime p)] (a b : ZMod p) :
    Function.Injective (pythonKey p (a := a) (b := b)) := AffineCanonicalCoordinates.point_coordinates_injective p a b

theorem csharp_injective (p : Nat) [Fact (Nat.Prime p)] (a b : ZMod p) :
    Function.Injective (csharpKey p (a := a) (b := b)) := by
  intro left right same
  apply python_injective p a b
  simpa only [decode_csharp] using congrArg decode same

theorem key_equalities (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (left right : (curve a b).Point) :
    (pythonKey p left = pythonKey p right ↔ left = right) ∧ (csharpKey p left = csharpKey p right ↔ left = right) :=
  ⟨(python_injective p a b).eq_iff, (csharp_injective p a b).eq_iff⟩

def coordinates (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (point : (curve a b).Point) : Nat × Nat :=
  (pythonKey p point).getD (0, 0)

theorem coordinate_bits (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (point : (curve a b).Point) :
    (coordinates p point).1.size ≤ p.size ∧ (coordinates p point).2.size ≤ p.size := by
  cases point with
  | zero => exact ⟨Nat.zero_le _, Nat.zero_le _⟩
  | some x y onCurve => exact ⟨Nat.size_le_size (ZMod.val_lt x).le, Nat.size_le_size (ZMod.val_lt y).le⟩

def comparisonCost (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (left right : (curve a b).Point) : Nat :=
  charge (coordinates p left).1 (coordinates p right).1 + charge (coordinates p left).2 (coordinates p right).2 + 4

def comparisonBudget (p : Nat) : Nat := 2 * (2 * p.size + 1)^2 + 4

theorem comparison_complete_cost (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (left right : (curve a b).Point) :
    comparisonCost p left right ≤ comparisonBudget p := by
  obtain ⟨leftX, leftY⟩ := coordinate_bits p left
  obtain ⟨rightX, rightY⟩ := coordinate_bits p right
  have first := charge_bound (coordinates p left).1 (coordinates p right).1 p.size
    (by simpa only [Int.natAbs_natCast] using leftX) (by simpa only [Int.natAbs_natCast] using rightX)
  have second := charge_bound (coordinates p left).2 (coordinates p right).2 p.size
    (by simpa only [Int.natAbs_natCast] using leftY) (by simpa only [Int.natAbs_natCast] using rightY)
  unfold comparisonCost comparisonBudget
  omega

def encodingCost (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (point : (curve a b).Point) : Nat :=
  (coordinates p point).1.size + (coordinates p point).2.size + 4

def encodingBudget (p : Nat) : Nat := 2 * p.size + 4

theorem encoding_complete_cost (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (point : (curve a b).Point) :
    encodingCost p point ≤ encodingBudget p := by
  obtain ⟨left, right⟩ := coordinate_bits p point
  unfold encodingCost encodingBudget
  omega

end Cryptopals.SEAGroupPointKeyWork
