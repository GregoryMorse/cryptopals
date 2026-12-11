import FiniteDisjointCellMixture

set_option autoImplicit false
set_option Elab.async false

/-! The disjoint-cell cardinal bound also gives an unconditional mass
inequality under the full finite uniform source. It includes the case where
the entire reached event has zero mass. -/
namespace Cryptopals.FiniteDisjointCellUnconditionalMass

open MeasureTheory ProbabilityTheory
open Cryptopals.FiniteDisjointCellMixture
open Cryptopals.Fault66FiniteProductMeasure

theorem disjoint_cell_card_bound
    {Index Source : Type*} [Fintype Index]
    (base good : Index → Finset Source)
    (baseDisjoint : Pairwise (fun first second : Index =>
      Disjoint (base first) (base second)))
    (included : ∀ index, good index ⊆ base index)
    (localBound : ∀ index,
      (base index).card ≤ 4097 * (good index).card) :
    (unionCells base).card ≤ 4097 * (unionCells good).card := by
  classical
  have goodDisjoint := good_cells_disjoint base good baseDisjoint included
  rw [union_cells_card base baseDisjoint,
    union_cells_card good goodDisjoint, Finset.mul_sum]
  exact Finset.sum_le_sum (fun index _ => localBound index)

theorem disjoint_cell_uniform_univ_lower_mass
    {Index Source : Type*} [Fintype Index] [Fintype Source]
    [Nonempty Source] [MeasurableSpace Source]
    [MeasurableSingletonClass Source]
    (base good : Index → Finset Source)
    (baseDisjoint : Pairwise (fun first second : Index =>
      Disjoint (base first) (base second)))
    (included : ∀ index, good index ⊆ base index)
    (localBound : ∀ index,
      (base index).card ≤ 4097 * (good index).card) :
    (uniformOn (Set.univ : Set Source)).real
        (↑(unionCells base) : Set Source) / 4097 ≤
      (uniformOn (Set.univ : Set Source)).real
        (↑(unionCells good) : Set Source) := by
  classical
  have cardinal := disjoint_cell_card_bound base good baseDisjoint
    included localBound
  have realBound : ((unionCells base).card : ℝ) ≤
      4097 * ((unionCells good).card : ℝ) := by
    exact_mod_cast cardinal
  have positive : (0 : ℝ) < ((Finset.univ : Finset Source).card : ℝ) := by
    exact_mod_cast (Fintype.card_pos_iff.mpr (inferInstance : Nonempty Source))
  have baseMass := uniform_finset_subset
    (Finset.univ : Finset Source) (unionCells base)
    (Finset.subset_univ _)
  have goodMass := uniform_finset_subset
    (Finset.univ : Finset Source) (unionCells good)
    (Finset.subset_univ _)
  simp only [Finset.coe_univ] at baseMass goodMass
  rw [baseMass, goodMass]
  apply (div_le_iff₀ (by norm_num : (0 : ℝ) < 4097)).2
  calc
    ((unionCells base).card : ℝ) /
        (Finset.univ : Finset Source).card ≤
      (4097 * ((unionCells good).card : ℝ)) /
        (Finset.univ : Finset Source).card := by
          gcongr
    _ = 4097 * (((unionCells good).card : ℝ) /
        (Finset.univ : Finset Source).card) := by ring
    _ = (((unionCells good).card : ℝ) /
        (Finset.univ : Finset Source).card) * 4097 := by ring

end Cryptopals.FiniteDisjointCellUnconditionalMass
