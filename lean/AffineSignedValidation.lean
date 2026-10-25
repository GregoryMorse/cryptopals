import AffineCoordinateValidation

set_option autoImplicit false

/-! Signed integer inputs are checked before conversion to natural canonical
coordinates. This models the public guard, including negative-coordinate
rejection, rather than silently reducing arbitrary raw coordinates modulo p.
The checked arithmetic is mathematical program semantics, not AST equivalence. -/
namespace Cryptopals.AffineSignedValidation

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineCanonicalCoordinates

variable (p : Nat) [Fact (Nat.Prime p)]

def liftCoordinates : Raw Nat → Raw Int :=
  Option.map (fun pair => ((pair.1 : Int), (pair.2 : Int)))

def lowerCoordinates : Raw Int → Raw Nat :=
  Option.map (fun pair => (pair.1.toNat, pair.2.toNat))

def pointCoordinates {a b : ZMod p} (point : (curve a b).Point) : Raw Int :=
  liftCoordinates (AffineCanonicalCoordinates.pointCoordinates p point)

def contains (a b : Int) : Raw Int → Bool
  | none => true
  | some (x, y) => decide (0 ≤ x ∧ x < p ∧ 0 ≤ y ∧ y < p ∧
      (y ^ 2 - (x ^ 3 + a * x + b)) % (p : Int) = 0)

theorem lower_lift (coordinates : Raw Nat) :
    lowerCoordinates (liftCoordinates coordinates) = coordinates := by
  cases coordinates with
  | none => rfl
  | some pair => rcases pair with ⟨x, y⟩; simp [lowerCoordinates, liftCoordinates]

theorem lift_injective : Function.Injective liftCoordinates := by
  intro left right same
  simpa only [lower_lift] using congrArg lowerCoordinates same

theorem remainder_zero (value : Int) :
    value % (p : Int) = 0 ↔ normalize p value = 0 := by
  have modulusNonzero : (p : Int) ≠ 0 := by exact_mod_cast (Fact.out : Nat.Prime p).ne_zero
  have nonneg := Int.emod_nonneg value modulusNonzero
  change value % (p : Int) = 0 ↔ (value % (p : Int)).toNat = 0
  rw [Int.toNat_eq_zero]
  omega

theorem contains_lift (a b : Int) (coordinates : Raw Nat) :
    contains p a b (liftCoordinates coordinates) =
      AffineCoordinateValidation.contains p a b coordinates := by
  cases coordinates with
  | none => rfl
  | some pair =>
      rcases pair with ⟨x, y⟩
      change decide (0 ≤ (x : Int) ∧ (x : Int) < p ∧ 0 ≤ (y : Int) ∧ (y : Int) < p ∧
        ((y : Int) ^ 2 - ((x : Int) ^ 3 + a * x + b)) % (p : Int) = 0) =
        decide (x < p ∧ y < p ∧ normalize p ((y : Int) ^ 2 - ((x : Int) ^ 3 + a * x + b)) = 0)
      congr 1
      apply propext
      rw [remainder_zero]
      omega

omit [Fact (Nat.Prime p)] in
theorem accepted_roundtrip (a b : Int) (coordinates : Raw Int)
    (accepted : contains p a b coordinates = true) :
    liftCoordinates (lowerCoordinates coordinates) = coordinates := by
  cases coordinates with
  | none => rfl
  | some pair =>
      rcases pair with ⟨x, y⟩
      simp only [contains, decide_eq_true_eq] at accepted
      simp only [lowerCoordinates, liftCoordinates, Option.map_some,
        Int.toNat_of_nonneg accepted.1, Int.toNat_of_nonneg accepted.2.2.1]

theorem contains_point (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) :
    contains p a b (pointCoordinates p point) = true := by
  exact (contains_lift p a b _).trans (AffineCoordinateValidation.contains_point p a b point)

theorem contains_iff_point (a b : Int) [(curve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (coordinates : Raw Int) : contains p a b coordinates = true ↔
      ∃ point : (curve (a : ZMod p) (b : ZMod p)).Point,
        pointCoordinates p point = coordinates := by
  constructor
  · intro accepted
    have roundtrip := accepted_roundtrip p a b coordinates accepted
    have lowered : AffineCoordinateValidation.contains p a b (lowerCoordinates coordinates) = true := by
      rw [← contains_lift, roundtrip]
      exact accepted
    obtain ⟨point, hp⟩ := (AffineCoordinateValidation.contains_iff_point p a b _).1 lowered
    exact ⟨point, (congrArg liftCoordinates hp).trans roundtrip⟩
  · rintro ⟨point, rfl⟩
    exact contains_point p a b point

theorem rejected_iff_no_point (a b : Int) [(curve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (coordinates : Raw Int) : contains p a b coordinates = false ↔
      ¬ ∃ point : (curve (a : ZMod p) (b : ZMod p)).Point,
        pointCoordinates p point = coordinates := by
  rw [← contains_iff_point]
  exact Bool.eq_false_iff

omit [Fact (Nat.Prime p)] in
theorem negative_coordinate_rejected (a b x y : Int) (negative : x < 0 ∨ y < 0) :
    contains p a b (some (x, y)) = false := by
  simp only [contains, decide_eq_false_iff_not]
  omega

omit [Fact (Nat.Prime p)] in
theorem noncanonical_coordinate_rejected (a b x y : Int)
    (tooLarge : (p : Int) ≤ x ∨ (p : Int) ≤ y) :
    contains p a b (some (x, y)) = false := by
  simp only [contains, decide_eq_false_iff_not]
  omega

def checkedAdd (a b : Int) (left right : Raw Int) : Except Unit (Raw Int) :=
  if contains p a b left && contains p a b right then
    (addCoordinates p (a : ZMod p) (lowerCoordinates left) (lowerCoordinates right)).map liftCoordinates
  else .error ()

def checkedScalar (a b : Int) (coordinates : Raw Int) (scalar : Int) : Except Unit (Raw Int) :=
  if contains p a b coordinates then
    (CanonicalScalarArithmetic.signed p (a : ZMod p) (lowerCoordinates coordinates) scalar).map liftCoordinates
  else .error ()

theorem checked_add_exact (a b : Int)
    (left right : (curve (a : ZMod p) (b : ZMod p)).Point) :
    checkedAdd p a b (pointCoordinates p left) (pointCoordinates p right) =
      .ok (pointCoordinates p (left + right)) := by
  rw [checkedAdd, contains_point, contains_point]
  change Except.map liftCoordinates (addCoordinates p (a : ZMod p)
    (lowerCoordinates (liftCoordinates (AffineCanonicalCoordinates.pointCoordinates p left)))
    (lowerCoordinates (liftCoordinates (AffineCanonicalCoordinates.pointCoordinates p right)))) = _
  rw [lower_lift, lower_lift, add_coordinates_group]
  rfl

theorem checked_scalar_exact (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (scalar : Int) :
    checkedScalar p a b (pointCoordinates p point) scalar =
      .ok (pointCoordinates p (scalar • point)) := by
  rw [checkedScalar, contains_point]
  change Except.map liftCoordinates (CanonicalScalarArithmetic.signed p (a : ZMod p)
    (lowerCoordinates (liftCoordinates (AffineCanonicalCoordinates.pointCoordinates p point))) scalar) = _
  rw [lower_lift, CanonicalScalarArithmetic.signed_exact]
  rfl

theorem checked_add_rejects_iff (a b : Int) [(curve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (left right : Raw Int) : checkedAdd p a b left right = .error () ↔
      contains p a b left = false ∨ contains p a b right = false := by
  by_cases hl : contains p a b left = true
  · by_cases hr : contains p a b right = true
    · obtain ⟨leftPoint, rfl⟩ := (contains_iff_point p a b left).1 hl
      obtain ⟨rightPoint, rfl⟩ := (contains_iff_point p a b right).1 hr
      simp [checked_add_exact, contains_point]
    · simp [checkedAdd, hl, hr]
  · simp [checkedAdd, hl]

theorem checked_scalar_rejects_iff (a b : Int) [(curve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (coordinates : Raw Int) (scalar : Int) : checkedScalar p a b coordinates scalar = .error () ↔
      contains p a b coordinates = false := by
  by_cases accepted : contains p a b coordinates = true
  · obtain ⟨point, rfl⟩ := (contains_iff_point p a b coordinates).1 accepted
    simp [checked_scalar_exact, contains_point]
  · simp [checkedScalar, accepted]

theorem negated_point_accepted (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) :
    contains p a b (pointCoordinates p (-point)) = true := contains_point p a b (-point)

def negateCoordinates : Raw Int → Raw Int
  | none => none
  | some (x, y) => some (x, (-y) % (p : Int))

theorem negate_lift (coordinates : Raw Nat) :
    negateCoordinates p (liftCoordinates coordinates) =
      liftCoordinates (AffineCanonicalCoordinates.negateCoordinates p coordinates) := by
  cases coordinates with
  | none => rfl
  | some pair =>
      rcases pair with ⟨x, y⟩
      have nonzero : (p : Int) ≠ 0 := by exact_mod_cast (Fact.out : Nat.Prime p).ne_zero
      have nonneg := Int.emod_nonneg (-(y : Int)) nonzero
      change some ((x : Int), (-(y : Int)) % (p : Int)) =
        some ((x : Int), (((-(y : Int)) % (p : Int)).toNat : Int))
      rw [Int.toNat_of_nonneg nonneg]

theorem negate_point (a b : ZMod p) (point : (curve a b).Point) :
    negateCoordinates p (pointCoordinates p point) = pointCoordinates p (-point) := by
  unfold pointCoordinates
  rw [negate_lift, point_coordinates_negate]

/-! The negative case checks membership again after negation, just as the
source recursive call does. Invalid inputs are rejected before either case. -/
def sourceScalar (a b : Int) (coordinates : Raw Int) (scalar : Int) : Except Unit (Raw Int) :=
  if contains p a b coordinates then
    match scalar with
    | .ofNat n => (CanonicalScalarArithmetic.natural p (a : ZMod p) (lowerCoordinates coordinates) n).map liftCoordinates
    | .negSucc n =>
        let negated := negateCoordinates p coordinates
        if contains p a b negated then
          (CanonicalScalarArithmetic.natural p (a : ZMod p) (lowerCoordinates negated) (n + 1)).map liftCoordinates
        else .error ()
  else .error ()

theorem source_scalar_exact (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (scalar : Int) :
    sourceScalar p a b (pointCoordinates p point) scalar =
      .ok (pointCoordinates p (scalar • point)) := by
  rw [sourceScalar.eq_def, contains_point]
  cases scalar with
  | ofNat n =>
      change Except.map liftCoordinates (CanonicalScalarArithmetic.natural p (a : ZMod p)
        (lowerCoordinates (liftCoordinates (AffineCanonicalCoordinates.pointCoordinates p point))) n) = _
      rw [lower_lift, CanonicalScalarArithmetic.natural_exact]
      rfl
  | negSucc n =>
      simp only [↓reduceIte, negate_point, contains_point]
      change Except.map liftCoordinates (CanonicalScalarArithmetic.natural p (a : ZMod p)
        (lowerCoordinates (liftCoordinates (AffineCanonicalCoordinates.pointCoordinates p (-point)))) (n + 1)) = _
      rw [lower_lift, CanonicalScalarArithmetic.natural_exact, negSucc_zsmul, neg_nsmul]
      rfl

theorem source_scalar_eq_checked (a b : Int) [(curve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (coordinates : Raw Int) (scalar : Int) :
    sourceScalar p a b coordinates scalar = checkedScalar p a b coordinates scalar := by
  by_cases accepted : contains p a b coordinates = true
  · obtain ⟨point, rfl⟩ := (contains_iff_point p a b coordinates).1 accepted
    rw [source_scalar_exact, checked_scalar_exact]
  · simp [sourceScalar, checkedScalar, accepted]

theorem source_scalar_rejects_iff (a b : Int) [(curve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (coordinates : Raw Int) (scalar : Int) :
    sourceScalar p a b coordinates scalar = .error () ↔ contains p a b coordinates = false := by
  rw [source_scalar_eq_checked, checked_scalar_rejects_iff]

end Cryptopals.AffineSignedValidation
