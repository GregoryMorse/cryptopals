import FiniteDisjointCellMixture

set_option autoImplicit false
set_option Elab.async false

/-! A finite index partitions a reached event. Intersecting every index cell
with one admission predicate and then taking the union is the same as
intersecting the reached event itself with admission. -/
namespace Cryptopals.FiniteIndexedAdmittedEvent

open Cryptopals.FiniteDisjointCellMixture

noncomputable def cell {Index Source : Type*} [Fintype Source]
    (priorIndex : Source → Index) (priorEvent : Index → Prop)
    (admitted : Source → Prop) (index : Index) : Finset Source := by
  classical
  exact Finset.univ.filter (fun source =>
    priorIndex source = index ∧ priorEvent index ∧ admitted source)

theorem mem_union_cells_iff_reached_and_admitted
    {Index Source : Type*} [Fintype Index] [Fintype Source]
    (priorIndex : Source → Index) (priorEvent : Index → Prop)
    (reached admitted : Source → Prop)
    (factor : ∀ source, reached source ↔ priorEvent (priorIndex source))
    (source : Source) :
    source ∈ unionCells (cell priorIndex priorEvent admitted) ↔
      reached source ∧ admitted source := by
  classical
  rw [mem_union_cells]
  constructor
  · rintro ⟨index, membership⟩
    have parts : priorIndex source = index ∧
        priorEvent index ∧ admitted source := by
      simpa [cell] using membership
    rcases parts with ⟨same, prior, accepted⟩
    exact ⟨(factor source).mpr (same ▸ prior), accepted⟩
  · rintro ⟨inReached, accepted⟩
    refine ⟨priorIndex source, ?_⟩
    simp [cell, (factor source).mp inReached, accepted]

end Cryptopals.FiniteIndexedAdmittedEvent
