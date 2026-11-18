import MontgomeryShortGroup
import AffineAbscissaFibers

set_option autoImplicit false
set_option Elab.async false

/-! Exact geometric fibers of the reduced Montgomery abscissa, including
the distinct fibers for infinity and the finite coordinate zero. -/
namespace Cryptopals.MontgomeryReducedFibers

open WeierstrassCurve
open MontgomeryLadder (rhs)
open MontgomeryShortGroup (scaledMontgomery toShort)
open AffineAbscissaFibers (abscissa)
open AffineGroupTranslation (coordinates)
open QuadraticTwistProjective (groupU)

variable {K : Type*} [Field K]

def reducedAbscissa (c d : K) (point : (scaledMontgomery c d).Point) : Option K :=
  (abscissa point).map (· / d)

abbrev Fiber (c d : K) (value : Option K) :=
  {point : (scaledMontgomery c d).Point // reducedAbscissa c d point = value}

abbrev Roots (c d u : K) :=
  {v : K // v ^ 2 = d * rhs (3 * c) u}

theorem decoded_reduced_abscissa [DecidableEq K] (c d : K) (scale : d ≠ 0)
    (point : (scaledMontgomery c d).Point) :
    groupU c d (toShort c d point) = reducedAbscissa c d point := by
  rw [MontgomeryShortGroup.decoded_u c d scale]
  simp only [reducedAbscissa, abscissa, Option.map_map, Function.comp_def]

private theorem scale_div (d x : K) (scale : d ≠ 0) : d * (x / d) = x := by
  rw [mul_comm, div_mul_cancel₀ _ scale]

theorem same_reduced_abscissa_iff (c d : K) (scale : d ≠ 0)
    (left right : (scaledMontgomery c d).Point) :
    reducedAbscissa c d left = reducedAbscissa c d right ↔ left = right ∨ left = -right := by
  have recover (value : Option K) : (value.map (· / d)).map (d * ·) = value := by
    cases value <;> simp only [Option.map_none, Option.map_some, scale_div d _ scale]
  refine ⟨?_, ?_⟩
  · intro same
    apply (AffineAbscissaFibers.same_abscissa_iff left right).mp
    simpa only [reducedAbscissa, recover] using congrArg (Option.map (d * ·)) same
  · intro signs
    exact congrArg (Option.map (· / d)) ((AffineAbscissaFibers.same_abscissa_iff left right).mpr signs)

private def pointOfRoot (c d u : K) (scale : d ≠ 0) (smooth : (scaledMontgomery c d).Δ ≠ 0)
    (root : Roots c d u) : Fiber c d (some u) := by
  have equation := (MontgomeryShortGroup.scaled_equation c d u root.val scale).mpr root.property
  have valid := (Affine.equation_iff_nonsingular_of_Δ_ne_zero smooth).mp equation
  refine ⟨Affine.Point.some (d * u) (d * root.val) valid, ?_⟩
  change some ((d * u) / d) = some u
  exact congrArg some ((div_eq_iff scale).2 (mul_comm d u))

noncomputable def finiteFiberEquiv (c d u : K) (scale : d ≠ 0) (smooth : (scaledMontgomery c d).Δ ≠ 0) :
    Roots c d u ≃ Fiber c d (some u) := by
  refine Equiv.ofBijective (pointOfRoot c d u scale smooth) ⟨?_, ?_⟩
  · intro first second same
    have ordinates := congrArg (fun point : Fiber c d (some u) => (coordinates point.val).map Prod.snd) same
    simp only [pointOfRoot, coordinates, Option.map_some, Option.some.injEq] at ordinates
    exact Subtype.ext (mul_left_cancel₀ scale ordinates)
  · rintro ⟨point, readout⟩
    cases point with
    | zero => cases readout
    | some x y valid =>
      change some (x / d) = some u at readout
      have rawX : d * u = x := by
        rw [← Option.some.inj readout, scale_div d x scale]
      have rawY : d * (y / d) = y := scale_div d y scale
      have root : (y / d) ^ 2 = d * rhs (3 * c) u := by
        apply (MontgomeryShortGroup.scaled_equation c d u (y / d) scale).mp
        rw [rawX, rawY]
        exact valid.1
      refine ⟨⟨y / d, root⟩, Subtype.ext ?_⟩
      simp only [pointOfRoot, Affine.Point.some.injEq]
      exact ⟨rawX, rawY⟩

open scoped Classical in
private theorem square_root_count (value : K) (two : (2 : K) ≠ 0) :
    Nat.card {root : K // root ^ 2 = value} =
      if value = 0 then 1 else if ∃ root : K, root ^ 2 = value then 2 else 0 := by
  by_cases zero : value = 0
  · subst value
    rw [ite_eq_left rfl]
    refine Nat.card_eq_one_iff_exists.mpr ⟨⟨0, by simp⟩, ?_⟩
    intro other
    exact Subtype.ext (sq_eq_zero_iff.mp other.property)
  · rw [ite_eq_right zero]
    by_cases existsRoot : ∃ root : K, root ^ 2 = value
    · rw [ite_eq_left existsRoot]
      obtain ⟨root, rootEq⟩ := existsRoot
      have different : root ≠ -root := by
        intro equal
        have doubled : 2 * root = 0 := by rw [two_mul]; exact eq_neg_iff_add_eq_zero.mp equal
        have rootZero := (mul_eq_zero.mp doubled).resolve_left two
        exact zero (by simpa only [rootZero, zero_pow (by decide : 2 ≠ 0)] using rootEq.symm)
      let entries : Bool → {v : K // v ^ 2 = value}
        | false => ⟨root, rootEq⟩
        | true => ⟨-root, by simpa only [neg_sq] using rootEq⟩
      have injective : Function.Injective entries := by
        intro a b same
        cases a <;> cases b
        · rfl
        · exact (different (congrArg Subtype.val same)).elim
        · exact (different (congrArg Subtype.val same).symm).elim
        · rfl
      have surjective : Function.Surjective entries := by
        intro other
        have equalSquare := other.property.trans rootEq.symm
        rcases sq_eq_sq_iff_eq_or_eq_neg.mp equalSquare with same | opposite
        · exact ⟨false, Subtype.ext same.symm⟩
        · exact ⟨true, Subtype.ext opposite.symm⟩
      have card := Nat.card_congr (Equiv.ofBijective entries ⟨injective, surjective⟩).symm
      simpa only [Nat.card_eq_fintype_card, Fintype.card_bool] using card
    · rw [ite_eq_right existsRoot]
      let : IsEmpty {root : K // root ^ 2 = value} := ⟨fun root => existsRoot ⟨root.val, root.property⟩⟩
      simp

open scoped Classical in
theorem finite_fiber_card (c d u : K) (scale : d ≠ 0) (smooth : (scaledMontgomery c d).Δ ≠ 0)
    (two : (2 : K) ≠ 0) :
    let value := d * rhs (3 * c) u
    Nat.card (Fiber c d (some u)) =
      if value = 0 then 1 else if ∃ root : K, root ^ 2 = value then 2 else 0 :=
  (Nat.card_congr (finiteFiberEquiv c d u scale smooth).symm).trans (square_root_count _ two)

theorem infinity_fiber_card (c d : K) : Nat.card (Fiber c d none) = 1 := by
  have equivalent : Fiber c d none ≃ AffineAbscissaFibers.Fiber (scaledMontgomery c d) none :=
    Equiv.subtypeEquivRight fun point => by cases point <;> simp [reducedAbscissa, abscissa, coordinates]
  exact (Nat.card_congr equivalent).trans (AffineAbscissaFibers.infinity_fiber_card _)

theorem zero_abscissa_fiber_card (c d : K) (scale : d ≠ 0) (smooth : (scaledMontgomery c d).Δ ≠ 0)
    (two : (2 : K) ≠ 0) : Nat.card (Fiber c d (some 0)) = 1 := by
  rw [finite_fiber_card c d 0 scale smooth two]
  simp [rhs]

end Cryptopals.MontgomeryReducedFibers
