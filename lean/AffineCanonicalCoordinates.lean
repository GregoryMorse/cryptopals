import AffineScalarArithmetic
import CanonicalPointKey
import SubgroupCrt57

set_option autoImplicit false

/-! Canonical nonnegative integer coordinates and signed modulo semantics.
Explicit modular expressions and both represented arithmetic routes
denote the same field operations. Canonical coordinates preserve equality,
including the separately tagged point at infinity. -/
namespace Cryptopals.AffineCanonicalCoordinates

open Cryptopals.AffinePointArithmetic

variable (p : Nat) [Fact (Nat.Prime p)]

def normalize (value : Int) : Nat := (value % (p : Int)).toNat

def exportCoordinates : Raw (ZMod p) → Raw Nat := Option.map (fun pair => (pair.1.val, pair.2.val))

def importCoordinates : Raw Nat → Raw (ZMod p) :=
  Option.map (fun pair => ((pair.1 : ZMod p), (pair.2 : ZMod p)))

def Canonical : Raw Nat → Prop
  | none => True
  | some (x, y) => x < p ∧ y < p

theorem normalize_value (value : Int) : normalize p value = (value : ZMod p).val :=
  (Cryptopals.AffineManualInverse.signed_normalization p value).symm

theorem normalize_bounded (value : Int) : normalize p value < p := by
  rw [normalize_value]
  exact ZMod.val_lt _

theorem csharp_normalization (value : Int) :
    (Cryptopals.SubgroupCrt57.normalizedTmod value (p : Int)).toNat = normalize p value := by
  rw [Cryptopals.SubgroupCrt57.normalized_tmod_eq_emod value p (by exact_mod_cast (Fact.out : Nat.Prime p).pos)]
  rfl

theorem import_export (point : Raw (ZMod p)) : importCoordinates p (exportCoordinates p point) = point := by
  cases point with
  | none => rfl
  | some pair => rcases pair with ⟨x, y⟩; simp [importCoordinates, exportCoordinates]

theorem export_import (point : Raw Nat) (valid : Canonical p point) : exportCoordinates p (importCoordinates p point) = point := by
  cases point with
  | none => rfl
  | some pair =>
      rcases pair with ⟨x, y⟩
      simp only [Canonical] at valid
      simp only [exportCoordinates, importCoordinates, Option.map_some, ZMod.val_natCast,
        Nat.mod_eq_of_lt valid.1, Nat.mod_eq_of_lt valid.2]

theorem export_canonical (point : Raw (ZMod p)) : Canonical p (exportCoordinates p point) := by
  cases point with
  | none => exact trivial
  | some pair => exact ⟨ZMod.val_lt pair.1, ZMod.val_lt pair.2⟩

theorem export_injective : Function.Injective (exportCoordinates p) := by
  intro left right same
  have castSame := congrArg (importCoordinates p) same
  simpa only [import_export] using castSame

theorem canonical_import_injective (left right : Raw Nat) (hl : Canonical p left) (hr : Canonical p right)
    (same : importCoordinates p left = importCoordinates p right) : left = right := by
  have values := congrArg (exportCoordinates p) same
  simpa only [export_import p left hl, export_import p right hr] using values

theorem normalized_add (left right : Nat) :
    ((left : ZMod p) + (right : ZMod p)).val = normalize p ((left : Int) + (right : Int)) := by
  rw [normalize_value]
  push_cast
  rfl

theorem normalized_subtract (left right : Nat) :
    ((left : ZMod p) - (right : ZMod p)).val = normalize p ((left : Int) - (right : Int)) := by
  rw [normalize_value]
  push_cast
  rfl

theorem normalized_multiply (left right : Nat) :
    ((left : ZMod p) * (right : ZMod p)).val = normalize p ((left : Int) * (right : Int)) := by
  rw [normalize_value]
  push_cast
  rfl

theorem normalized_negate (value : ZMod p) : normalize p (-(value.val : Int)) = (-value).val := by
  rw [normalize_value]
  simp only [Int.cast_neg, Int.cast_natCast, ZMod.natCast_zmod_val]

theorem normalized_curve_polynomial (a b : Int) (x : Nat) :
    ((x : ZMod p) ^ 3 + (a : ZMod p) * x + b).val =
      normalize p ((x : Int) ^ 3 + a * x + b) := by
  rw [normalize_value]
  push_cast
  rfl

def pointCoordinates {a b : ZMod p} (point : (curve a b).Point) : Raw Nat := exportCoordinates p (encode point)

theorem point_coordinates_injective (a b : ZMod p) :
    Function.Injective (pointCoordinates p (a := a) (b := b)) := (export_injective p).comp (encode_injective a b)

theorem point_coordinates_canonical (a b : ZMod p) (point : (curve a b).Point) : Canonical p (pointCoordinates p point) :=
  export_canonical p (encode point)

def negateCoordinates : Raw Nat → Raw Nat
  | none => none
  | some (x, y) => some (x, normalize p (-(y : Int)))

theorem negate_export (point : Raw (ZMod p)) : negateCoordinates p (exportCoordinates p point) = exportCoordinates p (negate point) := by
  cases point with
  | none => rfl
  | some pair =>
      rcases pair with ⟨x, y⟩
      simp only [negateCoordinates, exportCoordinates, negate, Option.map_some, normalized_negate]

theorem point_coordinates_negate (a b : ZMod p) (point : (curve a b).Point) :
    negateCoordinates p (pointCoordinates p point) = pointCoordinates p (-point) := by
  rw [pointCoordinates, negate_export, encode_negate]
  rfl

def addCoordinates (a : ZMod p) (left right : Raw Nat) : Except Unit (Raw Nat) :=
  (Cryptopals.AffineManualAddition.add p a (importCoordinates p left) (importCoordinates p right)).map (exportCoordinates p)

theorem add_coordinates_group (a b : ZMod p) (left right : (curve a b).Point) :
    addCoordinates p a (pointCoordinates p left) (pointCoordinates p right) = .ok (pointCoordinates p (left + right)) := by
  unfold addCoordinates pointCoordinates
  rw [import_export, import_export, Cryptopals.AffineManualAddition.add_group]
  rfl

private local instance : Fact (Nat.Prime 233970423115425145524320034830162017933) :=
  ⟨Cryptopals.PrattField.published_field_prime_literal⟩

omit p [Fact (Nat.Prime p)] in
theorem coordinates_source_key (point : (Cryptopals.ConcreteCurve.curve 11279326).Point) :
    pointCoordinates 233970423115425145524320034830162017933 point =
      Cryptopals.CanonicalPointKey.pythonKey point := by
  cases point <;> rfl

end Cryptopals.AffineCanonicalCoordinates
