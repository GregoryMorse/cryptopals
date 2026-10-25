import CanonicalScalarArithmetic

set_option autoImplicit false

/-! The actual canonical-coordinate membership guard supplies the smooth
curve points required by the arithmetic theorems. Thus callers supply
accepted coordinate inputs, not an extra successful inverse or point
certificate. The elliptic-curve domain remains explicit. -/
namespace Cryptopals.AffineCoordinateValidation

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineCanonicalCoordinates

variable (p : Nat) [Fact (Nat.Prime p)]

def contains (a b : Int) : Raw Nat → Bool
  | none => true
  | some (x, y) => decide (x < p ∧ y < p ∧
      normalize p ((y : Int) ^ 2 - ((x : Int) ^ 3 + a * x + b)) = 0)

theorem short_equation (a b x y : ZMod p) :
    (curve a b).Equation x y ↔ y ^ 2 = x ^ 3 + a * x + b := by
  simp [WeierstrassCurve.Affine.equation_iff, curve]

theorem source_equation (a b : Int) (x y : Nat) :
    normalize p ((y : Int) ^ 2 - ((x : Int) ^ 3 + a * x + b)) = 0 ↔
      (curve (a : ZMod p) (b : ZMod p)).Equation (x : ZMod p) (y : ZMod p) := by
  rw [normalize_value, ZMod.val_eq_zero, short_equation]
  push_cast
  exact sub_eq_zero

theorem finite_guard (a b : Int) (x y : Nat) :
    contains p a b (some (x, y)) = true ↔ x < p ∧ y < p ∧
      (curve (a : ZMod p) (b : ZMod p)).Equation (x : ZMod p) (y : ZMod p) := by
  simp only [contains, decide_eq_true_eq, source_equation]

theorem contains_point (a b : Int) (point : (curve (a : ZMod p) (b : ZMod p)).Point) :
    contains p a b (pointCoordinates p point) = true := by
  cases point with
  | zero => rfl
  | some x y onCurve =>
      change contains p a b (some (x.val, y.val)) = true
      rw [finite_guard]
      exact ⟨ZMod.val_lt x, ZMod.val_lt y, by simpa only [ZMod.natCast_zmod_val] using onCurve.1⟩

theorem contains_iff_point (a b : Int) [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] (coordinates : Raw Nat) :
    contains p a b coordinates = true ↔
      ∃ point : (curve (a : ZMod p) (b : ZMod p)).Point, pointCoordinates p point = coordinates := by
  constructor
  · intro accepted
    cases coordinates with
    | none => exact ⟨0, rfl⟩
    | some pair =>
        rcases pair with ⟨x, y⟩
        obtain ⟨xBound, yBound, equation⟩ := (finite_guard p a b x y).1 accepted
        let point : (curve (a : ZMod p) (b : ZMod p)).Point :=
          .some (x : ZMod p) (y : ZMod p)
            ((curve (a : ZMod p) (b : ZMod p)).equation_iff_nonsingular.mp equation)
        refine ⟨point, ?_⟩
        simp only [point, pointCoordinates, exportCoordinates, encode, Option.map_some,
          ZMod.val_natCast, Nat.mod_eq_of_lt xBound, Nat.mod_eq_of_lt yBound]
  · rintro ⟨point, rfl⟩
    exact contains_point p a b point

theorem source_add_total (a b : Int) [(curve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (left right : Raw Nat) (leftValid : contains p a b left = true) (rightValid : contains p a b right = true) :
    ∃ result, addCoordinates p (a : ZMod p) left right = .ok result ∧
      Canonical p result ∧ contains p a b result = true := by
  obtain ⟨leftPoint, rfl⟩ := (contains_iff_point p a b left).1 leftValid
  obtain ⟨rightPoint, rfl⟩ := (contains_iff_point p a b right).1 rightValid
  exact ⟨pointCoordinates p (leftPoint + rightPoint), add_coordinates_group p _ _ leftPoint rightPoint,
    point_coordinates_canonical p _ _ (leftPoint + rightPoint), contains_point p a b (leftPoint + rightPoint)⟩

theorem source_scalar_total (a b : Int) [(curve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (coordinates : Raw Nat) (valid : contains p a b coordinates = true) (scalar : Int) :
    ∃ result, Cryptopals.CanonicalScalarArithmetic.signed p (a : ZMod p) coordinates scalar = .ok result ∧
      Canonical p result ∧ contains p a b result = true := by
  obtain ⟨point, rfl⟩ := (contains_iff_point p a b coordinates).1 valid
  exact ⟨pointCoordinates p (scalar • point), Cryptopals.CanonicalScalarArithmetic.signed_exact p _ _ point scalar,
    point_coordinates_canonical p _ _ (scalar • point), contains_point p a b (scalar • point)⟩

end Cryptopals.AffineCoordinateValidation
