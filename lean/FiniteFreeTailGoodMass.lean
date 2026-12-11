import Fault66FiniteProductMeasure
import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false
set_option Elab.async false

/-! A finite independent tail can be left completely unrestricted while a
prior state is fixed. The same tail multiplicity appears in the admitted
source cell and in its good subset, so a local next-table/world count bound
survives conditioning on that cell. -/
namespace Cryptopals.FiniteFreeTailGoodMass

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66FiniteProductMeasure

noncomputable def admittedCell {Old Tail Table World : Type*}
    [Fintype Tail] (old : Old) (accepted : Finset Table)
    (worlds : Finset World) :
    Finset ((Old × Tail) × (Table × World)) := by
  classical
  exact (({old} : Finset Old).product Finset.univ).product
    (accepted.product worlds)

noncomputable def goodCell {Old Tail Table World : Type*}
    [Fintype Tail] (old : Old) (good : Finset (Table × World)) :
    Finset ((Old × Tail) × (Table × World)) := by
  classical
  exact (({old} : Finset Old).product Finset.univ).product good

theorem admitted_cell_card {Old Tail Table World : Type*}
    [Fintype Tail] (old : Old) (accepted : Finset Table)
    (worlds : Finset World) :
    (admittedCell (Tail := Tail) old accepted worlds).card =
      Fintype.card Tail * (accepted.card * worlds.card) := by
  classical
  simp [admittedCell, Finset.card_product]

theorem good_cell_card {Old Tail Table World : Type*}
    [Fintype Tail] (old : Old) (good : Finset (Table × World)) :
    (goodCell (Tail := Tail) old good).card =
      Fintype.card Tail * good.card := by
  classical
  simp [goodCell, Finset.card_product]

theorem good_cell_subset {Old Tail Table World : Type*}
    [Fintype Tail] (old : Old) (accepted : Finset Table)
    (worlds : Finset World) (good : Finset (Table × World))
    (goodSubset : good ⊆ accepted.product worlds) :
    goodCell (Tail := Tail) old good ⊆
      admittedCell (Tail := Tail) old accepted worlds := by
  classical
  exact Finset.product_subset_product Finset.Subset.rfl goodSubset

theorem admitted_cell_good_mass
    {Old Tail Table World : Type*} [Fintype Tail]
    [MeasurableSpace ((Old × Tail) × (Table × World))]
    [MeasurableSingletonClass ((Old × Tail) × (Table × World))]
    (old : Old) (accepted : Finset Table) (worlds : Finset World)
    (good : Finset (Table × World))
    (goodSubset : good ⊆ accepted.product worlds)
    (localBound : accepted.card * worlds.card ≤ 4097 * good.card)
    (cellPositive : 0 < (admittedCell (Tail := Tail) old accepted worlds).card) :
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑(admittedCell (Tail := Tail) old accepted worlds) :
        Set ((Old × Tail) × (Table × World)))).real
        (↑(goodCell (Tail := Tail) old good) :
          Set ((Old × Tail) × (Table × World))) := by
  classical
  let base := admittedCell (Tail := Tail) old accepted worlds
  let successes := goodCell (Tail := Tail) old good
  have included : successes ⊆ base :=
    good_cell_subset (Tail := Tail) old accepted worlds good goodSubset
  have cardBound : base.card ≤ 4097 * successes.card := by
    rw [show base.card = Fintype.card Tail *
      (accepted.card * worlds.card) from
      admitted_cell_card (Tail := Tail) old accepted worlds]
    rw [show successes.card = Fintype.card Tail * good.card from
      good_cell_card (Tail := Tail) old good]
    calc
      Fintype.card Tail * (accepted.card * worlds.card) ≤
          Fintype.card Tail * (4097 * good.card) :=
        Nat.mul_le_mul_left _ localBound
      _ = 4097 * (Fintype.card Tail * good.card) := by ac_rfl
  have positiveReal : (0 : ℝ) < base.card := by
    exact_mod_cast cellPositive
  have realBound : (base.card : ℝ) ≤ 4097 * (successes.card : ℝ) := by
    exact_mod_cast cardBound
  rw [uniform_finset_subset base successes included]
  apply (div_le_div_iff₀ (by norm_num : (0 : ℝ) < 4097)
    positiveReal).2
  nlinarith

noncomputable def pullbackCell {Source Coordinates : Type*}
    (split : Source ≃ Coordinates) (cell : Finset Coordinates) :
    Finset Source := by
  classical
  exact cell.image split.symm

theorem mem_pullback_cell {Source Coordinates : Type*}
    (split : Source ≃ Coordinates) (cell : Finset Coordinates)
    (source : Source) :
    source ∈ pullbackCell split cell ↔ split source ∈ cell := by
  classical
  unfold pullbackCell
  constructor
  · intro member
    obtain ⟨coordinate, inCell, same⟩ := Finset.mem_image.mp member
    have coordinateEq : coordinate = split source := by
      calc
        coordinate = split (split.symm coordinate) :=
          (split.apply_symm_apply coordinate).symm
        _ = split source := congrArg split same
    exact coordinateEq ▸ inCell
  · intro member
    exact Finset.mem_image.mpr
      ⟨split source, member, split.symm_apply_apply source⟩

theorem pullback_cell_card {Source Coordinates : Type*}
    (split : Source ≃ Coordinates) (cell : Finset Coordinates) :
    (pullbackCell split cell).card = cell.card := by
  classical
  exact Finset.card_image_of_injective cell split.symm.injective

theorem pullback_uniform_mass
    {Source Coordinates : Type*}
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    [MeasurableSpace Coordinates]
    [MeasurableSingletonClass Coordinates]
    (split : Source ≃ Coordinates)
    (base good : Finset Coordinates) (included : good ⊆ base) :
    (uniformOn (↑(pullbackCell split base) : Set Source)).real
        (↑(pullbackCell split good) : Set Source) =
      (uniformOn (↑base : Set Coordinates)).real
        (↑good : Set Coordinates) := by
  classical
  have pulledIncluded : pullbackCell split good ⊆
      pullbackCell split base := by
    unfold pullbackCell
    exact Finset.image_subset_image included
  rw [uniform_finset_subset _ _ pulledIncluded,
    uniform_finset_subset _ _ included,
    pullback_cell_card, pullback_cell_card]

end Cryptopals.FiniteFreeTailGoodMass
