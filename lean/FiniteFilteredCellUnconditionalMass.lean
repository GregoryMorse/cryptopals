import FiniteDisjointCellUnconditionalMass

set_option autoImplicit false
set_option Elab.async false

/-! Restrict a disjoint finite-cell lower mass certificate to any predicate
on the prior-state index. Empty selected cells contribute zero. -/
namespace Cryptopals.FiniteFilteredCellUnconditionalMass

open MeasureTheory ProbabilityTheory
open Cryptopals.FiniteDisjointCellMixture
open Cryptopals.FiniteDisjointCellUnconditionalMass

theorem filtered_cell_uniform_lower_mass
    {Index Source : Type*} [Fintype Index] [Fintype Source]
    [Nonempty Source] [MeasurableSpace Source]
    [MeasurableSingletonClass Source]
    (base good : Index → Finset Source)
    (baseDisjoint : Pairwise (fun first second : Index =>
      Disjoint (base first) (base second)))
    (included : ∀ index, good index ⊆ base index)
    (localBound : ∀ index,
      (base index).card ≤ 4097 * (good index).card)
    (select : Index → Prop) [DecidablePred select] :
    (uniformOn (Set.univ : Set Source)).real
        (↑(unionCells (fun index =>
          if select index then base index else ∅)) : Set Source) / 4097 ≤
      (uniformOn (Set.univ : Set Source)).real
        (↑(unionCells (fun index =>
          if select index then good index else ∅)) : Set Source) := by
  classical
  apply disjoint_cell_uniform_univ_lower_mass
  · intro first second different
    by_cases firstSelected : select first
    · by_cases secondSelected : select second
      · simpa only [firstSelected, secondSelected, ↓reduceIte] using
          baseDisjoint different
      · simp [secondSelected]
    · simp [firstSelected]
  · intro index
    by_cases selected : select index
    · simpa only [selected, ↓reduceIte] using included index
    · simp [selected]
  · intro index
    by_cases selected : select index
    · simpa only [selected, ↓reduceIte] using localBound index
    · simp [selected]

end Cryptopals.FiniteFilteredCellUnconditionalMass
