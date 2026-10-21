import Mathlib.LinearAlgebra.Dimension.Constructions
import Mathlib.LinearAlgebra.Span.Defs
import Mathlib.Tactic

set_option autoImplicit false

/-! Mathematical completeness of a rank-based greedy fallback for the
Challenge 64 public-effect selector. The host's packed highest-pivot loop
still needs a refinement to this span-membership decision. -/
namespace Cryptopals.GCM64GreedyWindow

noncomputable def greedy
    {K V : Type*} [Field K] [AddCommGroup V] [Module K V]
    [DecidableEq V] (selected : Finset V) : List V → Finset V
  | [] => selected
  | value :: rest => by
      classical
      exact if value ∈ Submodule.span K (selected : Set V) then
        greedy (K := K) selected rest
      else greedy (K := K) (insert value selected) rest

theorem greedy_span
    {K V : Type*} [Field K] [AddCommGroup V] [Module K V]
    [DecidableEq V] (selected : Finset V) (inputs : List V) :
    Submodule.span K (greedy (K := K) selected inputs : Set V) =
      Submodule.span K ((selected ∪ inputs.toFinset : Finset V) : Set V) := by
  induction inputs generalizing selected with
  | nil => simp [greedy]
  | cons value rest ih =>
      classical
      by_cases inside : value ∈ Submodule.span K (selected : Set V)
      · simp only [greedy, inside, ite_true]
        rw [ih]
        simp only [List.toFinset_cons, Finset.union_insert]
        rw [Finset.coe_insert, Submodule.span_insert_eq_span]
        exact (Submodule.span_mono (by
          intro x member
          exact Finset.mem_union_left _ member)) inside
      · simp only [greedy, inside, ite_false]
        rw [ih]
        congr 1
        ext x
        simp [List.toFinset_cons]

/-- Every accepted signature adds a direction outside the span of the
previously selected signatures. -/
theorem greedy_independent
    {K V : Type*} [Field K] [AddCommGroup V] [Module K V]
    [DecidableEq V] (selected : Finset V) (inputs : List V)
    (initial : LinearIndepOn K id (selected : Set V)) :
    LinearIndepOn K id (greedy (K := K) selected inputs : Set V) := by
  induction inputs generalizing selected with
  | nil => simpa [greedy] using initial
  | cons value rest ih =>
      classical
      by_cases inside : value ∈ Submodule.span K (selected : Set V)
      · simpa only [greedy, inside, ite_true] using ih selected initial
      · have outside : value ∉ (selected : Set V) := by
          intro member
          exact inside (Submodule.subset_span member)
        have expanded : LinearIndepOn K id ((insert value selected : Finset V) : Set V) := by
          rw [Finset.coe_insert]
          exact (linearIndepOn_id_insert (K := K) outside).2 ⟨initial, inside⟩
        simpa only [greedy, inside, ite_false] using
          ih (insert value selected) expanded

/-- If the available public signatures span at least `width` dimensions,
rank-greedy selection cannot stop with fewer than `width` signatures. -/
theorem greedy_card_at_least_rank
    {K V : Type*} [Field K] [AddCommGroup V] [Module K V]
    [DecidableEq V] (selected : Finset V) (inputs : List V)
    (width : Nat)
    (fullRank : width <= Module.finrank K
      (Submodule.span K ((selected ∪ inputs.toFinset : Finset V) : Set V))) :
    width <= (greedy (K := K) selected inputs).card := by
  rw [← greedy_span selected inputs] at fullRank
  exact fullRank.trans (by
    simpa only [Set.finrank] using
      (finrank_span_finset_le_card (R := K)
        (greedy (K := K) selected inputs)))

theorem greedy_finds_seventeen_of_spanning_witness
    {K V : Type*} [Field K] [AddCommGroup V] [Module K V]
    [DecidableEq V] (inputs : List V)
    (witness : Fin 17 → V)
    (independent : LinearIndependent K witness)
    (covered : ∀ index,
      witness index ∈ Submodule.span K (inputs.toFinset : Set V)) :
    17 <= (greedy (K := K) ∅ inputs).card := by
  have inclusion : Submodule.span K (Set.range witness) <=
      Submodule.span K (inputs.toFinset : Set V) := by
    apply Submodule.span_le.mpr
    rintro value ⟨index, rfl⟩
    exact covered index
  have rankBound := Submodule.finrank_mono inclusion
  rw [finrank_span_eq_card independent] at rankBound
  have fullRank : 17 <= Module.finrank K
      (Submodule.span K (inputs.toFinset : Set V)) := by
    simpa using rankBound
  have emptyUnion : (∅ ∪ inputs.toFinset : Finset V) = inputs.toFinset := by
    ext value
    simp
  apply greedy_card_at_least_rank (K := K) (∅ : Finset V) inputs 17
  rw [emptyUnion]
  exact fullRank

/-- A complete basis of the dependency space also spans the public effects
of any seventeen source edits in that space. Thus rank-greedy selection of
the basis images finds the required window. -/
theorem greedy_linear_image_finds_seventeen
    {K V W : Type*} [Field K] [AddCommGroup V] [Module K V] [DecidableEq V]
    [AddCommGroup W] [Module K W] [DecidableEq W]
    (effect : V →ₗ[K] W) (basis : List V) (witness : Fin 17 → V)
    (covered : ∀ index,
      witness index ∈ Submodule.span K (basis.toFinset : Set V))
    (independent : LinearIndependent K (effect ∘ witness)) :
    17 ≤ (greedy (K := K) ∅ (basis.map effect)).card := by
  apply greedy_finds_seventeen_of_spanning_witness
    (K := K) (basis.map effect) (effect ∘ witness) independent
  intro index
  have mapped : effect (witness index) ∈
      (Submodule.span K (basis.toFinset : Set V)).map effect :=
    ⟨witness index, covered index, rfl⟩
  rw [Submodule.map_span] at mapped
  have image_eq : effect '' (basis.toFinset : Set V) =
      ((basis.map effect).toFinset : Set W) := by
    ext value
    simp
  simpa only [image_eq, Function.comp_apply] using mapped

theorem greedy_linear_image_seventeen_independent
    {K V W : Type*} [Field K] [AddCommGroup V] [Module K V] [DecidableEq V]
    [AddCommGroup W] [Module K W] [DecidableEq W]
    (effect : V →ₗ[K] W) (basis : List V) (witness : Fin 17 → V)
    (covered : ∀ index,
      witness index ∈ Submodule.span K (basis.toFinset : Set V))
    (independent : LinearIndependent K (effect ∘ witness)) :
    17 ≤ (greedy (K := K) ∅ (basis.map effect)).card ∧
      LinearIndepOn K id
        (greedy (K := K) ∅ (basis.map effect) : Set W) := by
  refine ⟨greedy_linear_image_finds_seventeen effect basis witness covered
    independent, ?_⟩
  apply greedy_independent (K := K) ∅ (basis.map effect)
  simp

/-- The selector's complete scan contains a width-seventeen independent
window, so an implementation may stop as soon as it has selected seventeen
signatures. -/
theorem exists_seventeen_effect_window
    {K V W : Type*} [Field K] [AddCommGroup V] [Module K V] [DecidableEq V]
    [AddCommGroup W] [Module K W] [DecidableEq W]
    (effect : V →ₗ[K] W) (basis : List V) (witness : Fin 17 → V)
    (covered : ∀ index,
      witness index ∈ Submodule.span K (basis.toFinset : Set V))
    (independent : LinearIndependent K (effect ∘ witness)) :
    ∃ window : Finset W,
      window ⊆ greedy (K := K) ∅ (basis.map effect) ∧
      window.card = 17 ∧ LinearIndepOn K id (window : Set W) := by
  obtain ⟨enough, chosen⟩ := greedy_linear_image_seventeen_independent
    effect basis witness covered independent
  obtain ⟨window, subset, count⟩ := Finset.exists_subset_card_eq enough
  refine ⟨window, subset, count, chosen.mono ?_⟩
  intro value member
  exact subset member

end Cryptopals.GCM64GreedyWindow
