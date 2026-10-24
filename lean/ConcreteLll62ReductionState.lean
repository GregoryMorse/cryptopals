import ConcreteLll62GramSchmidt
import LllStateInitialization62
import LllIteration62
import LllReducedPrefix62

set_option autoImplicit false

/-! The global invariant for the actual published integer basis, copied
from its already proved Gram--Schmidt tables. Finite transformations and
one complete source iteration require no supplied successful-result data. -/
namespace Cryptopals.ConcreteLll62ReductionState

open LllGramSchmidtUpdates62 LllReductionState62 LllStateInitialization62

def basis (row column : Fin 22) : Int := ConcreteLll62SourceBridge.hostCell row column

def initial : State 22 22 := initialState basis

theorem published_source_rows : sourceRows basis = ConcreteLll62GramSchmidt.inputRows := by
  unfold sourceRows ConcreteLll62GramSchmidt.inputRows
  rfl

theorem published_source_data : sourceData basis = ConcreteLll62GramSchmidt.initialized := by
  unfold sourceData ConcreteLll62GramSchmidt.initialized
  rw [published_source_rows]

theorem published_independent : LinearIndependent Rat (fun row => rationalize (basis row)) := by
  exact ConcreteLll62FullRank.rows_linearly_independent

theorem initial_valid : Valid initial := initialized_valid basis published_independent

theorem initialization_returns :
    LllGramSchmidtGuard62.checkedRun (sourceRows basis) = some (sourceData basis) := by
  exact initialization_guard_returns basis (by norm_num) published_independent

theorem full_size_reduction (row : Fin 22) :
    Valid (LllDescendingReduction62.reducePrefix initial row row.val le_rfl) ∧
      (∀ column : Fin 22, column < row →
        |(LllDescendingReduction62.reducePrefix initial row row.val le_rfl).mu row column| ≤
          (1 : Rat) / 2) ∧
      IntegerLatticeRowOperations.lattice
          (LllDescendingReduction62.reducePrefix initial row row.val le_rfl).basis =
        IntegerLatticeRowOperations.lattice basis := by
  obtain ⟨valid, reduced⟩ := LllDescendingReduction62.complete_size_reduction initial initial_valid row
  exact ⟨valid, reduced, LllDescendingReduction62.prefix_preserves_lattice initial row row.val le_rfl⟩

theorem admissible_replay (instructions : List (LllStateReplay62.Instruction 22))
    (admissible : ∀ step ∈ instructions, LllStateReplay62.Admissible step) :
    Valid (LllStateReplay62.replay initial instructions) ∧
      LinearIndependent Rat (fun row => rationalize
        ((LllStateReplay62.replay initial instructions).basis row)) ∧
      IntegerLatticeRowOperations.lattice (LllStateReplay62.replay initial instructions).basis =
        IntegerLatticeRowOperations.lattice basis := by
  exact ⟨LllStateReplay62.replay_preserves_valid initial initial_valid instructions admissible,
    LllStateReplay62.replay_preserves_independence initial initial_valid instructions admissible,
    LllStateReplay62.replay_preserves_lattice initial instructions admissible⟩

theorem outer_iteration (index : Nat) (lower : 1 ≤ index) (upper : index < 22) :
    Valid (LllIteration62.iteration initial index lower upper).1 ∧
      (1 ≤ (LllIteration62.iteration initial index lower upper).2 ∧
        (LllIteration62.iteration initial index lower upper).2 ≤ 22) ∧
      IntegerLatticeRowOperations.lattice (LllIteration62.iteration initial index lower upper).1.basis =
        IntegerLatticeRowOperations.lattice basis := by
  exact ⟨LllIteration62.iteration_preserves_valid initial initial_valid index lower upper,
    LllIteration62.iteration_index_bounds initial index lower upper,
    LllIteration62.iteration_preserves_lattice initial index lower upper⟩

theorem initial_processed_prefix : LllReducedPrefix62.ReducedBefore initial 1 :=
  LllReducedPrefix62.initial_prefix initial

theorem first_iteration_processed_prefix :
    LllReducedPrefix62.ReducedBefore
      (LllIteration62.iteration initial 1 (by norm_num) (by norm_num)).1
      (LllIteration62.iteration initial 1 (by norm_num) (by norm_num)).2 := by
  exact LllReducedPrefix62.iteration_preserves_prefix initial 1 (by norm_num) (by norm_num)
    initial_processed_prefix

end Cryptopals.ConcreteLll62ReductionState
