import IntegerBatchInverse
import SchoofProjective

set_option autoImplicit false

/-! Source-shaped affine and shifted/scaled x-coordinate batch decoding.
The inverse list is computed by the manual integer two-pass program.
Length, order, canonical outputs and infinity markers are exact. -/
namespace Cryptopals.JacobianBatchDecode

open Cryptopals.AffineCanonicalCoordinates

abbrev Point := SchoofProjective.Point Nat

def importPoint (p : Nat) (point : Point) : SchoofProjective.Point (ZMod p) :=
  ⟨point.x, point.y, point.z⟩

def decodeWithInverse (p : Nat) (point : Point) (inverse : Nat) : Option (Nat × Nat) :=
  if inverse = 0 then none else
    let square := normalize p ((inverse : Int) * inverse)
    some (normalize p ((point.x : Int) * square),
      normalize p ((point.y : Int) * square * inverse))

def twistWithInverse (p : Nat) (scale shift : Int) (point : Point) (inverse : Nat) : Nat :=
  if inverse = 0 then 0 else
    let x := normalize p ((point.x : Int) * inverse * inverse)
    normalize p ((x : Int) * scale - shift)

variable (p : Nat) [Fact (Nat.Prime p)]

def affine (points : List Point) : Except Unit (List (Option (Nat × Nat))) := do
  let inverses ← IntegerBatchInverse.batch p (points.map (fun point => point.z))
  pure (List.zipWith (decodeWithInverse p) points inverses)

def twist (scale shift : Int) (points : List Point) : Except Unit (List Nat) := do
  let inverses ← IntegerBatchInverse.batch p (points.map (fun point => point.z))
  pure (List.zipWith (twistWithInverse p scale shift) points inverses)

def twistSpecification (scale shift : Int) (point : Point) : ZMod p :=
  ((SchoofProjective.affine (importPoint p point)).map
    (fun pair => pair.1 * (scale : ZMod p) - (shift : ZMod p))).getD 0

theorem decode_field (point : Point) (valid : point.z < p) :
    importCoordinates p (decodeWithInverse p point ((point.z : ZMod p)⁻¹).val) =
      SchoofProjective.affine (importPoint p point) := by
  by_cases zero : point.z = 0
  · simp [decodeWithInverse, zero, importCoordinates, SchoofProjective.affine, importPoint]
  · have nonzero := (IntegerBatchInverse.canonical_zero p point.z valid).not.2 zero
    have inverseNonzero : ((point.z : ZMod p)⁻¹).val ≠ 0 := by
      rw [ne_eq, ZMod.val_eq_zero, inv_eq_zero]
      exact nonzero
    simp [decodeWithInverse, importCoordinates, inverseNonzero, SchoofProjective.affine,
      importPoint, nonzero, IntegerBatchInverse.normalize_field, div_eq_mul_inv,
      pow_succ, mul_assoc]

theorem twist_field (scale shift : Int) (point : Point) (valid : point.z < p) :
    (twistWithInverse p scale shift point ((point.z : ZMod p)⁻¹).val : ZMod p) =
      twistSpecification p scale shift point := by
  by_cases zero : point.z = 0
  · simp [twistWithInverse, zero, twistSpecification, SchoofProjective.affine, importPoint]
  · have nonzero := (IntegerBatchInverse.canonical_zero p point.z valid).not.2 zero
    have inverseNonzero : ((point.z : ZMod p)⁻¹).val ≠ 0 := by
      rw [ne_eq, ZMod.val_eq_zero, inv_eq_zero]
      exact nonzero
    simp [twistWithInverse, inverseNonzero, twistSpecification, SchoofProjective.affine,
      importPoint, nonzero, IntegerBatchInverse.normalize_field, div_eq_mul_inv,
      pow_succ, mul_assoc]

theorem decode_canonical (point : Point) (inverse : Nat) :
    Canonical p (decodeWithInverse p point inverse) := by
  unfold decodeWithInverse
  split
  · exact trivial
  · exact ⟨normalize_bounded p _, normalize_bounded p _⟩

theorem twist_canonical (scale shift : Int) (point : Point) (inverse : Nat) :
    twistWithInverse p scale shift point inverse < p := by
  unfold twistWithInverse
  split
  · exact (Fact.out : Nat.Prime p).pos
  · apply normalize_bounded

theorem zip_same_map {A B C : Type*} (combine : A → B → C) (project : A → B) (values : List A) :
    List.zipWith combine values (values.map project) = values.map (fun value => combine value (project value)) := by
  induction values with
  | nil => rfl
  | cons value remaining ih => simp only [List.map_cons, List.zipWith_cons_cons, ih]

theorem affine_exact (points : List Point) (valid : ∀ point ∈ points, point.z < p) :
    affine p points = .ok (points.map (fun point => decodeWithInverse p point ((point.z : ZMod p)⁻¹).val)) := by
  have denominators : ∀ value ∈ points.map (fun point => point.z), value < p := by
    intro value member
    obtain ⟨point, hp, rfl⟩ := List.mem_map.1 member
    exact valid point hp
  rw [affine, IntegerBatchInverse.batch_inverse_values p _ denominators]
  change Except.ok (List.zipWith (decodeWithInverse p) points _) = _
  simp only [List.map_map, zip_same_map, Function.comp_apply]

theorem twist_exact (scale shift : Int) (points : List Point) (valid : ∀ point ∈ points, point.z < p) :
    twist p scale shift points = .ok (points.map (fun point => twistWithInverse p scale shift point ((point.z : ZMod p)⁻¹).val)) := by
  have denominators : ∀ value ∈ points.map (fun point => point.z), value < p := by
    intro value member
    obtain ⟨point, hp, rfl⟩ := List.mem_map.1 member
    exact valid point hp
  rw [twist, IntegerBatchInverse.batch_inverse_values p _ denominators]
  change Except.ok (List.zipWith (twistWithInverse p scale shift) points _) = _
  simp only [List.map_map, zip_same_map, Function.comp_apply]

theorem affine_correct (points : List Point) (valid : ∀ point ∈ points, point.z < p) :
    (affine p points).map (fun decoded => decoded.map (importCoordinates p)) =
      .ok (points.map (fun point => SchoofProjective.affine (importPoint p point))) := by
  rw [affine_exact p points valid]
  change Except.ok ((points.map (fun point => decodeWithInverse p point ((point.z : ZMod p)⁻¹).val)).map (importCoordinates p)) = _
  congr 1
  rw [List.map_map]
  apply List.map_congr_left
  intro point member
  exact decode_field p point (valid point member)

theorem twist_correct (scale shift : Int) (points : List Point) (valid : ∀ point ∈ points, point.z < p) :
    (twist p scale shift points).map (fun decoded => decoded.map (fun value : Nat => (value : ZMod p))) =
      .ok (points.map (twistSpecification p scale shift)) := by
  rw [twist_exact p scale shift points valid]
  change Except.ok ((points.map (fun point => twistWithInverse p scale shift point ((point.z : ZMod p)⁻¹).val)).map (fun value : Nat => (value : ZMod p))) = _
  congr 1
  rw [List.map_map]
  apply List.map_congr_left
  intro point member
  exact twist_field p scale shift point (valid point member)

theorem affine_length (points : List Point) (valid : ∀ point ∈ points, point.z < p) :
    (affine p points).map List.length = .ok points.length := by
  rw [affine_exact p points valid]
  change Except.ok (List.map _ points).length = _
  rw [List.length_map]

theorem twist_length (scale shift : Int) (points : List Point) (valid : ∀ point ∈ points, point.z < p) :
    (twist p scale shift points).map List.length = .ok points.length := by
  rw [twist_exact p scale shift points valid]
  change Except.ok (List.map _ points).length = _
  rw [List.length_map]

end Cryptopals.JacobianBatchDecode
