import Fault66FiniteProductMeasure
import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false
set_option Elab.async false

/-! A finite disjoint family of reached source cells preserves a uniform
lower conditional mass when every cell satisfies the same local cardinal
bound. Empty cells contribute zero, so no artificial positive-mass premise
is needed for each index. -/
namespace Cryptopals.FiniteDisjointCellMixture

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66FiniteProductMeasure

noncomputable def unionCells {Index Source : Type*}
    [Fintype Index] (cells : Index → Finset Source) :
    Finset Source := by
  classical
  exact Finset.univ.biUnion cells

theorem mem_union_cells {Index Source : Type*}
    [Fintype Index] (cells : Index → Finset Source)
    (source : Source) :
    source ∈ unionCells cells ↔
      ∃ index : Index, source ∈ cells index := by
  classical
  simp [unionCells]

theorem union_cells_card {Index Source : Type*}
    [Fintype Index] (cells : Index → Finset Source)
    (disjoint : Pairwise (fun first second : Index =>
      Disjoint (cells first) (cells second))) :
    (unionCells cells).card = ∑ index, (cells index).card := by
  classical
  have pairwise : ((Finset.univ : Finset Index) : Set Index).PairwiseDisjoint
      cells := by
    intro first _ second _ different
    exact disjoint different
  exact Finset.card_biUnion pairwise

theorem union_cells_subset {Index Source : Type*}
    [Fintype Index] (base good : Index → Finset Source)
    (included : ∀ index, good index ⊆ base index) :
    unionCells good ⊆ unionCells base := by
  classical
  intro source membership
  obtain ⟨index, _, inGood⟩ := Finset.mem_biUnion.mp membership
  exact Finset.mem_biUnion.mpr
    ⟨index, Finset.mem_univ _, included index inGood⟩

theorem good_cells_disjoint {Index Source : Type*}
    (base good : Index → Finset Source)
    (baseDisjoint : Pairwise (fun first second : Index =>
      Disjoint (base first) (base second)))
    (included : ∀ index, good index ⊆ base index) :
    Pairwise (fun first second : Index =>
      Disjoint (good first) (good second)) := by
  intro first second different
  apply Finset.disjoint_left.mpr
  intro source inFirst inSecond
  exact Finset.disjoint_left.mp (baseDisjoint different)
    (included first inFirst) (included second inSecond)

theorem disjoint_cell_uniform_good_mass
    {Index Source : Type*} [Fintype Index]
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    (base good : Index → Finset Source)
    (baseDisjoint : Pairwise (fun first second : Index =>
      Disjoint (base first) (base second)))
    (included : ∀ index, good index ⊆ base index)
    (localBound : ∀ index,
      (base index).card ≤ 4097 * (good index).card)
    (positive : 0 < (unionCells base).card) :
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑(unionCells base) : Set Source)).real
        (↑(unionCells good) : Set Source) := by
  classical
  have goodDisjoint := good_cells_disjoint base good baseDisjoint included
  have cardBound : (unionCells base).card ≤
      4097 * (unionCells good).card := by
    rw [union_cells_card base baseDisjoint,
      union_cells_card good goodDisjoint, Finset.mul_sum]
    exact Finset.sum_le_sum (fun index _ => localBound index)
  have realBound : ((unionCells base).card : ℝ) ≤
      4097 * ((unionCells good).card : ℝ) := by
    exact_mod_cast cardBound
  have positiveReal : (0 : ℝ) < (unionCells base).card := by
    exact_mod_cast positive
  rw [uniform_finset_subset _ _ (union_cells_subset base good included)]
  apply (div_le_div_iff₀ (by norm_num : (0 : ℝ) < 4097)
    positiveReal).2
  nlinarith

end Cryptopals.FiniteDisjointCellMixture
