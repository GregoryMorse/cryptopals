import DdfCachedLoop63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Ordered output and the derivative-gcd accept/reject branch of optimized
DDF. Mathematical input validation supplies the state invariants; successful
factor searches or precomputed output lists are not premises. -/
namespace Cryptopals.DdfCachedResult63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordSquareFree
open GF128WordFrobenius PolynomialWordCanonical DdfCachedState63 DdfCachedLoop63

abbrev Word := GF128Bit.Word

def Increasing (entries : List Entry) : Prop := entries.Pairwise (fun left right => left.2 < right.2)

theorem loop_increasing (state : State) : Increasing (loop state).entries := by
  rw [loop]
  split
  · rename_i active
    split_ifs with unit
    · exact loop_increasing (step state)
    · apply List.pairwise_cons.mpr
      refine ⟨?_, loop_increasing (step state)⟩
      intro entry member
      have bounds := loop_entry_bounds (step state) entry member
      have index := step_degree state
      change state.algebra.degree < entry.2
      omega
  · exact List.Pairwise.nil
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem terminal_index_lower (state : State) : ∀ entry ∈ terminalEntry state,
    (loop state).finalState.algebra.degree ≤ entry.2 := by
  dsimp only [terminalEntry]
  split
  · simp only [List.not_mem_nil, false_implies, implies_true]
  · rename_i nonunit
    intro entry member
    have same := List.mem_singleton.mp member
    subst entry
    have irreducible := tail_irreducible state nonunit
    have lower := (loop state).finalState.algebra.minimumDegree _ irreducible dvd_rfl
    have length := current_length (loop state).finalState
    omega

theorem output_increasing (state : State) : Increasing (factorDegrees state) := by
  rw [factorDegrees_eq]
  apply List.pairwise_append.mpr
  refine ⟨loop_increasing state, ?_, ?_⟩
  · dsimp only [terminalEntry]
    split <;> simp
  · intro left leftMember right rightMember
    exact lt_of_lt_of_le (loop_entry_bounds state left leftMember).2
      (terminal_index_lower state right rightMember)

theorem source_certificate (value : List Word) (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic) (squarefree : Squarefree (denote value))
    (canonical : trimWords value = value) :
    let state := initial value nonempty monic squarefree canonical
    product (factorDegrees state) = denote value ∧
      (∀ entry ∈ factorDegrees state, Classified entry) ∧
      Increasing (factorDegrees state) ∧ (loop state).rounds ≤ value.length - 1 := by
  let state := initial value nonempty monic squarefree canonical
  refine ⟨total_reconstruction state, total_classified state, output_increasing state, ?_⟩
  exact loop_rounds_bound state

def checkedBuckets (value : List Word) (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic) (canonical : trimWords value = value) : Option (List Entry) :=
  if accepted : squareFreeLayerCertified value = true then
    let squarefree := squareFreeLayerCertified_sound value nonempty accepted
    some (factorDegrees (initial value nonempty monic squarefree canonical))
  else none

theorem checked_sound (value : List Word) (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic) (canonical : trimWords value = value) (entries : List Entry)
    (accepted : checkedBuckets value nonempty monic canonical = some entries) :
    product entries = denote value ∧ (∀ entry ∈ entries, Classified entry) ∧ Increasing entries := by
  unfold checkedBuckets at accepted
  split at accepted
  · rename_i certified
    have same := Option.some.inj accepted
    subst entries
    have quality := source_certificate value nonempty monic
      (squareFreeLayerCertified_sound value nonempty certified) canonical
    exact ⟨quality.1, quality.2.1, quality.2.2.1⟩
  · contradiction

theorem checked_complete (value : List Word) (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic) (canonical : trimWords value = value)
    (squarefree : Squarefree (denote value)) :
    ∃ entries, checkedBuckets value nonempty monic canonical = some entries := by
  have accepted := squareFreeLayerCertified_complete value nonempty squarefree
  simp only [checkedBuckets, accepted, dite_true]
  exact ⟨_, rfl⟩

theorem checked_reject_iff (value : List Word) (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic) (canonical : trimWords value = value) :
    checkedBuckets value nonempty monic canonical = none ↔ ¬Squarefree (denote value) := by
  constructor
  · intro rejected squarefree
    obtain ⟨entries, accepted⟩ := checked_complete value nonempty monic canonical squarefree
    rw [rejected] at accepted
    contradiction
  · intro nonsquarefree
    have rejected : ¬squareFreeLayerCertified value = true := by
      intro accepted
      exact nonsquarefree (squareFreeLayerCertified_sound value nonempty accepted)
    simp [checkedBuckets, rejected]

end Cryptopals.DdfCachedResult63
