import LllTermination62
import LllStateInitialization62

set_option autoImplicit false

/-! Compose the actual guarded Gram--Schmidt initialization with the total
source-shaped reduction loop. Independence is a property of the integer
input, not a promise about a precomputed output or a supplied trace. -/
namespace Cryptopals.LllCompleteReduction62

open LllReductionState62 LllStateInitialization62 LllReducedPrefix62 LllTermination62

def reduceIndependent {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) : Result m n :=
  let start := initialState basis
  if nonempty : 1 ≤ m then finish start (initialized_valid basis independent) 1 le_rfl nonempty
  else ⟨start, 0⟩

theorem reduction_correct {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    Valid (reduceIndependent basis independent).state ∧
      IsReduced (reduceIndependent basis independent).state ∧
      IntegerLatticeRowOperations.lattice (reduceIndependent basis independent).state.basis =
        IntegerLatticeRowOperations.lattice basis ∧
      (reduceIndependent basis independent).iterations ≤ measure (initialState basis) 1 := by
  dsimp only [reduceIndependent]
  split
  · rename_i nonempty
    exact finish_correct (initialState basis) (initialized_valid basis independent)
      1 le_rfl nonempty (initial_prefix _)
  · rename_i empty
    refine ⟨initialized_valid basis independent, ?_, rfl, Nat.zero_le _⟩
    constructor
    · intro row
      have := row.isLt
      omega
    · intro row
      have := row.isLt
      omega

theorem reduction_preserves_independence {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    LinearIndependent Rat (fun row => rationalize ((reduceIndependent basis independent).state.basis row)) := by
  exact rational_basis_independent _ (reduction_correct basis independent).1

theorem reduction_preserves_lattice {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    IntegerLatticeRowOperations.lattice (reduceIndependent basis independent).state.basis =
      IntegerLatticeRowOperations.lattice basis := by
  exact (reduction_correct basis independent).2.2.1

theorem reduction_returns_reduced {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    IsReduced (reduceIndependent basis independent).state := by
  exact (reduction_correct basis independent).2.1

theorem reduction_iteration_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    (reduceIndependent basis independent).iterations ≤
      (LllIntegerPotential62.integerPotential (initialState basis)).toNat * (m + 1) + (m - 1) := by
  exact (reduction_correct basis independent).2.2.2

theorem nonempty_source_execution {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (nonempty : 1 ≤ m) :
    Execution (initialState basis) 1 (reduceIndependent basis independent).state
      (reduceIndependent basis independent).iterations := by
  simpa only [reduceIndependent, dite_eq_left nonempty] using
    finish_execution (initialState basis) (initialized_valid basis independent) 1 le_rfl nonempty

end Cryptopals.LllCompleteReduction62
