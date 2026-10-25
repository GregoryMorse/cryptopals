import CanonicalRootSigns
import AffineCoordinateValidation

set_option autoImplicit false

/-! Canonical manual point lifts and their actual negations. The computed
two-element list is exactly the complete fiber of the finite x-coordinate,
including coincident ordinates. Nonsingularity is supplied by ellipticity. -/
namespace Cryptopals.CanonicalPointSigns

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineCanonicalCoordinates

variable (p : Nat) [Fact (Nat.Prime p)] (a b : Int)

abbrev Point := (curve (a : ZMod p) (b : ZMod p)).Point

def coordinate : Point p a b → Option Nat
  | .zero => none
  | .some x _ _ => some x.val

variable [(curve (a : ZMod p) (b : ZMod p)).IsElliptic]

noncomputable def pointLift (input : Int) : Option (Point p a b) := by
  classical
  exact (IntegerCurveCoordinates.lift p 0 a b input).bind fun pair =>
    if valid : (curve (a : ZMod p) (b : ZMod p)).Equation (pair.1 : ZMod p) (pair.2 : ZMod p) then
      some (.some (pair.1 : ZMod p) (pair.2 : ZMod p)
        ((curve (a : ZMod p) (b : ZMod p)).equation_iff_nonsingular.1 valid))
    else none

noncomputable def points (input : Int) : List (Point p a b) :=
  (pointLift p a b input).toList.flatMap fun point => [point, -point]

omit [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] in
theorem coordinate_neg (point : Point p a b) : coordinate p a b (-point) = coordinate p a b point := by
  cases point <;> rfl

omit [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] in
theorem coordinate_eq_iff_sign (left right : Point p a b) :
    coordinate p a b left = coordinate p a b right ↔ left = right ∨ left = -right := by
  constructor
  · intro same
    apply WeierstrassCurve.Affine.Point.eq_or_eq_neg_of_xRep_eq_xRep
    cases left with
    | zero => cases right <;> simp_all [coordinate]
    | some x y valid =>
        cases right with
        | zero => simp only [coordinate, reduceCtorEq] at same
        | some otherX otherY otherValid =>
            have values := Option.some.inj same
            have fields := congrArg (fun value : Nat => (value : ZMod p)) values
            simp only [ZMod.natCast_zmod_val] at fields
            simp only [WeierstrassCurve.Affine.Point.xRep_some, fields]
  · rintro (rfl | rfl)
    · rfl
    · exact coordinate_neg p a b right

omit [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] in
theorem lift_equation (large : 2 < p) (input : Int) (pair : Nat × Nat)
    (found : IntegerCurveCoordinates.lift p 0 a b input = some pair) :
    (curve (a : ZMod p) (b : ZMod p)).Equation (pair.1 : ZMod p) (pair.2 : ZMod p) := by
  have square := (IntegerCurveCoordinates.lift_sound p large 0 a b input pair found).2.2.2.2
  rw [AffineCoordinateValidation.short_equation]
  simpa only [IntegerCurveCoordinates.polynomial, Int.cast_zero, zero_mul, add_zero, zero_add,
    pow_succ, pow_zero, one_mul] using square

theorem lift_from_coordinates (large : 2 < p) (input : Int) (pair : Nat × Nat)
    (found : IntegerCurveCoordinates.lift p 0 a b input = some pair) :
    ∃ point, pointLift p a b input = some point ∧ coordinate p a b point = some (normalize p input) := by
  have valid := lift_equation p a b large input pair found
  have sound := IntegerCurveCoordinates.lift_sound p large 0 a b input pair found
  refine ⟨.some (pair.1 : ZMod p) (pair.2 : ZMod p)
    ((curve (a : ZMod p) (b : ZMod p)).equation_iff_nonsingular.1 valid), ?_, ?_⟩
  · simp only [pointLift, found, Option.bind_some, dite_eq_left valid]
  · rw [coordinate, ZMod.val_natCast, Nat.mod_eq_of_lt sound.2.1, sound.1]

theorem point_lift_sound (large : 2 < p) (input : Int) (point : Point p a b)
    (found : pointLift p a b input = some point) : coordinate p a b point = some (normalize p input) := by
  obtain ⟨pair, lifted, returned⟩ := Option.bind_eq_some_iff.1 found
  have valid := lift_equation p a b large input pair lifted
  have sound := IntegerCurveCoordinates.lift_sound p large 0 a b input pair lifted
  have same := Option.some.inj (by simpa only [dite_eq_left valid] using returned)
  subst point
  rw [coordinate, ZMod.val_natCast, Nat.mod_eq_of_lt sound.2.1, sound.1]

theorem lift_exists_of_point (large : 2 < p) (input : Int) (point : Point p a b)
    (same : coordinate p a b point = some (normalize p input)) :
    ∃ lifted, pointLift p a b input = some lifted ∧ coordinate p a b lifted = some (normalize p input) := by
  have accepted : IntegerCurveCoordinates.accepts p 0 a b input = true := by
    apply (IntegerCurveCoordinates.accepts_exact p large 0 a b input).2
    cases point with
    | zero => simp only [coordinate, reduceCtorEq] at same
    | some x y valid =>
        have values := Option.some.inj same
        have fields := congrArg (fun value : Nat => (value : ZMod p)) values
        simp only [ZMod.natCast_zmod_val, IntegerCurveCoordinates.normalize_field] at fields
        have square := (AffineCoordinateValidation.short_equation p (a : ZMod p) (b : ZMod p) x y).1 valid.1
        refine ⟨y, ?_⟩
        simpa only [IntegerCurveCoordinates.polynomial, Int.cast_zero, zero_mul, add_zero, zero_add,
          pow_succ, pow_zero, one_mul, ← fields] using square
  obtain ⟨pair, found⟩ := (IntegerCurveCoordinates.lift_exists_iff p large 0 a b input).2 accepted
  exact lift_from_coordinates p a b large input pair found

theorem points_of_lift (input : Int) (point : Point p a b) (found : pointLift p a b input = some point) :
    points p a b input = [point, -point] := by
  simp only [points, found, Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil]

theorem points_exact (large : 2 < p) (input : Int) (point : Point p a b) :
    point ∈ points p a b input ↔ coordinate p a b point = some (normalize p input) := by
  constructor
  · intro member
    obtain ⟨lifted, included, chosen⟩ := List.mem_flatMap.1 member
    have found := Option.mem_toList.1 included
    have liftedCoordinate := point_lift_sound p a b large input lifted found
    simp only [List.mem_cons, List.not_mem_nil, or_false] at chosen
    rcases chosen with rfl | rfl
    · exact liftedCoordinate
    · exact (coordinate_neg p a b lifted).trans liftedCoordinate
  · intro same
    obtain ⟨lifted, found, liftedSame⟩ := lift_exists_of_point p a b large input point same
    rw [points_of_lift p a b input lifted found]
    have signs := (coordinate_eq_iff_sign p a b point lifted).1 (same.trans liftedSame.symm)
    simpa only [List.mem_cons, List.not_mem_nil, or_false] using signs

theorem points_length_le (input : Int) : (points p a b input).length ≤ 2 := by
  cases found : pointLift p a b input <;> simp [points, found]

theorem points_complete (large : 2 < p) (point : Point p a b) (input : Nat)
    (same : coordinate p a b point = some input) : point ∈ points p a b input := by
  have within : input < p := by
    cases point with
    | zero => simp only [coordinate, reduceCtorEq] at same
    | some x y valid =>
        have value := Option.some.inj same
        rw [← value]
        exact ZMod.val_lt _
  apply (points_exact p a b large input point).2
  simpa only [normalize_value, Int.cast_natCast, ZMod.val_natCast, Nat.mod_eq_of_lt within] using same

end Cryptopals.CanonicalPointSigns
