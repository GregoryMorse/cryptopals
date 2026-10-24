import LllDescendingReduction62
import LllAdjacentSwap62

set_option autoImplicit false

/-! Finite replay of source-shaped integer instructions, carrying the
entire Gram--Schmidt invariant. Admissibility checks index order only;
it does not assert that rounding or Lovasz selected an instruction. -/
namespace Cryptopals.LllStateReplay62

open LllReductionState62

inductive Instruction (m : Nat) where
  | subtract (row previous : Fin m) (multiple : Int)
  | exchange (left right : Fin m)

def Admissible {m : Nat} : Instruction m → Prop
  | .subtract row previous _ => previous < row
  | .exchange left right => right.val = left.val + 1

def integerInstruction {m : Nat} : Instruction m → IntegerLatticeRowOperations.Operation (Fin m)
  | .subtract row previous multiple => .reduce row previous multiple
  | .exchange left right => .swap left right

def applyInstruction {m n : Nat} (state : State m n) : Instruction m → State m n
  | .subtract row previous multiple => LllSizeReduction62.reduce state row previous multiple
  | .exchange left right => LllAdjacentSwap62.swap state left right

def replay {m n : Nat} (state : State m n) (instructions : List (Instruction m)) : State m n :=
  instructions.foldl applyInstruction state

theorem instruction_basis {m n : Nat} (state : State m n) (instruction : Instruction m) :
    (applyInstruction state instruction).basis =
      IntegerLatticeRowOperations.applyOperation state.basis (integerInstruction instruction) := by
  cases instruction <;> rfl

theorem instruction_preserves_valid {m n : Nat} (state : State m n) (valid : Valid state)
    (instruction : Instruction m) (admissible : Admissible instruction) :
    Valid (applyInstruction state instruction) := by
  cases instruction with
  | subtract row previous multiple =>
    exact LllSizeReduction62.reduction_preserves_valid state valid row previous multiple admissible
  | exchange left right => exact LllAdjacentSwap62.swap_preserves_valid state valid left right admissible

theorem instruction_preserves_lattice {m n : Nat} (state : State m n)
    (instruction : Instruction m) (admissible : Admissible instruction) :
    IntegerLatticeRowOperations.lattice (applyInstruction state instruction).basis =
      IntegerLatticeRowOperations.lattice state.basis := by
  cases instruction with
  | subtract row previous multiple =>
    exact LllSizeReduction62.reduction_preserves_lattice state row previous multiple admissible
  | exchange left right => exact LllAdjacentSwap62.swap_preserves_lattice state left right

theorem replay_basis {m n : Nat} (state : State m n) (instructions : List (Instruction m)) :
    (replay state instructions).basis =
      IntegerLatticeRowOperations.replay state.basis (instructions.map integerInstruction) := by
  induction instructions generalizing state with
  | nil => rfl
  | cons instruction remaining ih =>
    change (replay (applyInstruction state instruction) remaining).basis =
      IntegerLatticeRowOperations.replay
        (IntegerLatticeRowOperations.applyOperation state.basis (integerInstruction instruction))
        (remaining.map integerInstruction)
    rw [ih, instruction_basis]

theorem replay_preserves_valid {m n : Nat} (state : State m n) (valid : Valid state)
    (instructions : List (Instruction m)) (admissible : ∀ step ∈ instructions, Admissible step) :
    Valid (replay state instructions) := by
  induction instructions generalizing state with
  | nil => exact valid
  | cons instruction remaining ih =>
    exact ih (applyInstruction state instruction)
      (instruction_preserves_valid state valid instruction (admissible instruction (by simp)))
      (fun step member => admissible step (by simp [member]))

theorem replay_preserves_lattice {m n : Nat} (state : State m n)
    (instructions : List (Instruction m)) (admissible : ∀ step ∈ instructions, Admissible step) :
    IntegerLatticeRowOperations.lattice (replay state instructions).basis =
      IntegerLatticeRowOperations.lattice state.basis := by
  induction instructions generalizing state with
  | nil => rfl
  | cons instruction remaining ih =>
    change IntegerLatticeRowOperations.lattice
      (replay (applyInstruction state instruction) remaining).basis = _
    rw [ih _ (fun step member => admissible step (by simp [member])),
      instruction_preserves_lattice state instruction (admissible instruction (by simp))]

theorem replay_preserves_independence {m n : Nat} (state : State m n) (valid : Valid state)
    (instructions : List (Instruction m)) (admissible : ∀ step ∈ instructions, Admissible step) :
    LinearIndependent Rat (fun row => rationalize ((replay state instructions).basis row)) := by
  exact rational_basis_independent _ (replay_preserves_valid state valid instructions admissible)

end Cryptopals.LllStateReplay62
