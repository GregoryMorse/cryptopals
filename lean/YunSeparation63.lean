import YunSource63
import Mathlib.RingTheory.Coprime.Lemmas

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Coprimality of the actual emitted Yun layers and the residual square.
This prevents reconstruction from hiding repeated factors in distinct layers. -/
namespace Cryptopals.YunSeparation63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordSquareFree YunSource63

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

noncomputable def currentProduct (state : State) : Polynomial Field :=
  denote state.algebra.remaining ^ state.algebra.multiplicity * denote state.algebra.repeated

theorem layer_coprime_next (state : State) :
    IsCoprime (denote (yunLayer state.algebra)) (currentProduct (step state)) := by
  have remainingSquarefree : Squarefree (denote (yunLayer state.algebra) * denote (step state).algebra.remaining) := by
    rw [mul_comm, (layer_exact state).2]
    exact state.remainingSquarefree
  have coprimeRemaining : IsCoprime (denote (yunLayer state.algebra)) (denote (step state).algebra.remaining) :=
    isRelPrime_iff_isCoprime.mp (squarefree_mul_iff.mp remainingSquarefree).1
  have coprimeRepeated : IsCoprime (denote (yunLayer state.algebra)) (denote (step state).algebra.repeated) :=
    yunLayer_reduced_coprime _ _ state.algebra.remainingNonempty
  exact coprimeRemaining.pow_right.mul_right coprimeRepeated

theorem entry_divides_current (state : State) (entry : Entry) (member : entry ∈ (loop state).entries) :
    denote entry.1 ∣ currentProduct state := by
  rw [loop] at member
  split at member
  · cases member
  · rcases List.mem_append.mp member with first | later
    · dsimp only [emitted] at first
      split at first
      · cases first
      · have same := List.mem_singleton.mp first
        subst entry
        have dividesRemaining : denote (yunLayer state.algebra) ∣ denote state.algebra.remaining :=
          ⟨denote (step state).algebra.remaining, by rw [← (layer_exact state).2]; ring⟩
        exact (dvd_pow_self _ (Nat.ne_of_gt state.multiplicityPositive)).trans
          ((pow_dvd_pow_of_dvd dividesRemaining state.algebra.multiplicity).trans (dvd_mul_right _ _))
    · have dividesNext := entry_divides_current (step state) entry later
      have identity := multiplicity_step_identity state.algebra.remaining state.algebra.repeated
        state.algebra.remainingNonempty state.algebra.multiplicity
      have nextDivides : currentProduct (step state) ∣ currentProduct state := by
        refine ⟨denote (yunLayer state.algebra) ^ state.algebra.multiplicity, ?_⟩
        rw [currentProduct, identity]
        dsimp [currentProduct, step, yunLayer, yunStep, reducedRepeatedWords]
        ring
      exact dividesNext.trans nextDivides
  termination_by measure state
  decreasing_by apply step_measure_strict; assumption

theorem terminal_divides_current (state : State) :
    denote (loop state).finalState.algebra.repeated ∣ currentProduct state := by
  have reconstruction := yunLoop_reconstruction state.algebra
  rw [← (loop_eq state).1, ← (loop_eq state).2, loop_terminal_unit state, PolynomialWordCanonical.denote_one,
    one_pow, mul_one] at reconstruction
  exact ⟨yunProduct (loop state).entries, by rw [currentProduct, reconstruction]; ring⟩

theorem loop_pairwise_coprime (state : State) :
    (loop state).entries.Pairwise (fun left right => IsCoprime (denote left.1) (denote right.1)) := by
  rw [loop]
  split
  · exact List.Pairwise.nil
  · have next := loop_pairwise_coprime (step state)
    dsimp only []
    dsimp only [emitted]
    split
    · exact next
    · apply List.pairwise_cons.mpr
      refine ⟨?_, next⟩
      intro entry member
      exact (layer_coprime_next state).of_isCoprime_of_dvd_right (entry_divides_current (step state) entry member)
  termination_by measure state
  decreasing_by apply step_measure_strict; assumption

theorem loop_layers_coprime_terminal (state : State) :
    ∀ entry ∈ (loop state).entries,
      IsCoprime (denote entry.1) (denote (loop state).finalState.algebra.repeated) := by
  rw [loop]
  split
  · simp only [List.not_mem_nil, false_implies, implies_true]
  · intro entry member
    rcases List.mem_append.mp member with first | later
    · dsimp only [emitted] at first
      split at first
      · cases first
      · have same := List.mem_singleton.mp first
        subst entry
        exact (layer_coprime_next state).of_isCoprime_of_dvd_right (terminal_divides_current (step state))
    · exact loop_layers_coprime_terminal (step state) entry later
  termination_by measure state
  decreasing_by apply step_measure_strict; assumption

end Cryptopals.YunSeparation63
