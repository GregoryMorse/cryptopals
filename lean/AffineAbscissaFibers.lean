module

public import AffineGroupTranslation
public import Mathlib.SetTheory.Cardinal.Finite
public import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import all AffineGroupTranslation

set_option autoImplicit false

/-! The optional abscissa distinguishes infinity from every finite point.
Each occupied fiber is exactly one orbit under point negation. -/
public section

namespace Cryptopals.AffineAbscissaFibers

open WeierstrassCurve
open AffineGroupTranslation (coordinates translate translation translated_coordinates)
open scoped BigOperators

variable {K : Type*} [Field K]

def abscissa {W : Affine K} (point : W.Point) : Option K :=
  (coordinates point).map Prod.fst

abbrev Fiber (W : Affine K) (value : Option K) :=
  {point : W.Point // abscissa point = value}

abbrev Occupied (W : Affine K) :=
  {value : Option K // Nonempty (Fiber W value)}

theorem abscissa_neg {W : Affine K} (point : W.Point) : abscissa (-point) = abscissa point := by
  cases point <;> rfl

theorem same_abscissa_iff {W : Affine K} (left right : W.Point) :
    abscissa left = abscissa right ↔ left = right ∨ left = -right := by
  cases left with
  | zero =>
    cases right <;> simp [abscissa, coordinates, Affine.Point.neg_some]
  | some x y nonsingular =>
    cases right with
    | zero =>
      have zeroNeg : -(Affine.Point.zero : W.Point) = .zero := rfl
      simp [abscissa, coordinates, zeroNeg]
    | some u v valid =>
      simpa only [abscissa, coordinates, Option.map_some, Option.some.injEq] using
        (Affine.Point.X_eq_iff (h₁ := nonsingular) (h₂ := valid))

theorem finite_point_fixed_iff {W : Affine K} {x y : K} (valid : W.Nonsingular x y) :
    (Affine.Point.some x y valid : W.Point) = -Affine.Point.some x y valid ↔
      2 * y + W.a₁ * x + W.a₃ = 0 := by
  simp only [Affine.Point.neg_some, Affine.Point.some.injEq, true_and, Affine.negY]
  rw [eq_sub_iff_add_eq, eq_sub_iff_add_eq, eq_neg_iff_add_eq_zero, two_mul]
  simp only [add_assoc, add_left_comm, add_comm]

open scoped Classical in
theorem occupied_fiber_card {W : Affine K} (point : W.Point) :
    Nat.card (Fiber W (abscissa point)) = if point = -point then 1 else 2 := by
  by_cases fixed : point = -point
  · rw [ite_eq_left fixed]
    refine Nat.card_eq_one_iff_exists.mpr ⟨⟨point, rfl⟩, ?_⟩
    intro other
    apply Subtype.ext
    exact ((same_abscissa_iff other.val point).mp other.property).elim id
      (fun opposite => opposite.trans fixed.symm)
  · rw [ite_eq_right fixed]
    let entries : Bool → Fiber W (abscissa point)
      | false => ⟨point, rfl⟩
      | true => ⟨-point, abscissa_neg point⟩
    have injective : Function.Injective entries := by
      intro left right same
      cases left <;> cases right
      · rfl
      · exact (fixed (congrArg Subtype.val same)).elim
      · exact (fixed (congrArg Subtype.val same).symm).elim
      · rfl
    have surjective : Function.Surjective entries := by
      intro other
      rcases (same_abscissa_iff other.val point).mp other.property with equal | opposite
      · exact ⟨false, Subtype.ext equal.symm⟩
      · exact ⟨true, Subtype.ext opposite.symm⟩
    have equalCard := Nat.card_congr (Equiv.ofBijective entries ⟨injective, surjective⟩).symm
    simpa only [Nat.card_eq_fintype_card, Fintype.card_bool] using equalCard

theorem infinity_fiber_card (W : Affine K) : Nat.card (Fiber W none) = 1 := by
  have fixed : (0 : W.Point) = -0 := rfl
  exact (occupied_fiber_card (0 : W.Point)).trans (ite_eq_left fixed)

open scoped Classical in
private theorem fixed_fiber_card {W : Affine K} (point : W.Point) :
    Nat.card {other : Fiber W (abscissa point) // other.val = -other.val} =
      if point = -point then 1 else 0 := by
  by_cases fixed : point = -point
  · rw [ite_eq_left fixed]
    refine Nat.card_eq_one_iff_exists.mpr ⟨⟨⟨point, rfl⟩, fixed⟩, ?_⟩
    intro other
    apply Subtype.ext
    apply Subtype.ext
    exact ((same_abscissa_iff other.val.val point).mp other.val.property).elim id
      (fun opposite => opposite.trans fixed.symm)
  · rw [ite_eq_right fixed]
    let : IsEmpty {other : Fiber W (abscissa point) // other.val = -other.val} := ⟨fun other => by
      have selfNeg := other.property
      rcases (same_abscissa_iff other.val.val point).mp other.val.property with equal | opposite
      · rw [equal] at selfNeg
        exact fixed selfNeg
      · rw [opposite, neg_neg] at selfNeg
        exact fixed selfNeg.symm⟩
    simp

open scoped Classical in
theorem fiber_card (W : Affine K) (value : Option K) :
    Nat.card (Fiber W value) =
      if ∃ point : Fiber W value, point.val = -point.val then 1
      else if Nonempty (Fiber W value) then 2 else 0 := by
  by_cases hasFixed : ∃ point : Fiber W value, point.val = -point.val
  · obtain ⟨⟨point, h⟩, fixed⟩ := hasFixed
    subst value
    rw [ite_eq_left ⟨⟨point, rfl⟩, fixed⟩, occupied_fiber_card, ite_eq_left fixed]
  · rw [ite_eq_right hasFixed]
    by_cases hasPoint : Nonempty (Fiber W value)
    · rw [ite_eq_left hasPoint]
      obtain ⟨⟨point, h⟩⟩ := hasPoint
      subst value
      rw [occupied_fiber_card, ite_eq_right (fun fixed => hasFixed ⟨⟨point, rfl⟩, fixed⟩)]
    · let : IsEmpty (Fiber W value) := ⟨fun point => hasPoint ⟨point⟩⟩
      simp [hasPoint]

theorem translated_abscissa [DecidableEq K] (curve : WeierstrassCurve K) (shift : K)
    (point : curve.toAffine.Point) :
    abscissa (translate curve shift point) = (abscissa point).map (fun x => x + shift) := by
  simp only [abscissa, translated_coordinates, Option.map_map, Function.comp_def]

private def occupiedValue {W : Affine K} (point : W.Point) : Occupied W :=
  ⟨abscissa point, ⟨⟨point, rfl⟩⟩⟩

private theorem card_partition (W : Affine K) [Finite W.Point] [Fintype (Occupied W)]
    (predicate : W.Point → Prop) :
    Nat.card {point // predicate point} =
      ∑ value : Occupied W, Nat.card {point : Fiber W value.val // predicate point.val} := by
  let projected (point : {point // predicate point}) : Occupied W := occupiedValue point.val
  rw [← Nat.card_sigma]
  exact Nat.card_congr ((Equiv.sigmaFiberEquiv projected).symm.trans (Equiv.sigmaCongrRight fun _ => {
    toFun point := ⟨⟨point.val.val, congrArg Subtype.val point.property⟩, point.val.property⟩
    invFun point := ⟨⟨point.val.val, point.property⟩, Subtype.ext point.val.property⟩
    left_inv _ := rfl
    right_inv _ := rfl }))

theorem occupied_card (W : Affine K) [Finite W.Point] :
    2 * Nat.card (Occupied W) = Nat.card W.Point + Nat.card {point : W.Point // point = -point} := by
  classical
  have surjective : Function.Surjective (occupiedValue (W := W)) := by
    rintro ⟨_, ⟨⟨point, rfl⟩⟩⟩
    exact ⟨point, rfl⟩
  let : Finite (Occupied W) := Finite.of_surjective _ surjective
  let : Fintype (Occupied W) := Fintype.ofFinite _
  have points : Nat.card W.Point = ∑ value : Occupied W, Nat.card (Fiber W value.val) := by
    calc
      _ = Nat.card {point : W.Point // True} :=
        Nat.card_congr (Equiv.subtypeUnivEquiv fun _ => True.intro).symm
      _ = ∑ value : Occupied W, Nat.card {point : Fiber W value.val // True} :=
        card_partition W (fun _ => True)
      _ = _ := Finset.sum_congr rfl fun _ _ =>
        Nat.card_congr (Equiv.subtypeUnivEquiv fun _ => True.intro)
  have fixed := card_partition W (fun point => point = -point)
  calc
    _ = ∑ _ : Occupied W, (2 : Nat) := by simp [Nat.card_eq_fintype_card, Nat.mul_comm]
    _ = ∑ value : Occupied W, (Nat.card (Fiber W value.val) +
        Nat.card {point : Fiber W value.val // point.val = -point.val}) := by
      apply Finset.sum_congr rfl
      rintro ⟨_, ⟨⟨point, rfl⟩⟩⟩ _
      rw [occupied_fiber_card, fixed_fiber_card]
      split <;> rfl
    _ = _ := by rw [Finset.sum_add_distrib, ← points, ← fixed]

end Cryptopals.AffineAbscissaFibers
