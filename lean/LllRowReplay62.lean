import Std

/-! Small, explicit integer-row semantics for the Challenge 62 LLL receipt.
The host trace consists only of unimodular size reductions and adjacent swaps.
Each recorded stage can be checked by Lean's kernel from literal matrices. -/
namespace Cryptopals.LllRowReplay62

inductive Step where
  | reduce (row previous : Nat) (multiple : Int)
  | swap (row : Nat)
  deriving Repr, DecidableEq

/-- An operation is an invertible integer-row update on a matrix of this size. -/
def validStep (size : Nat) : Step → Bool
  | .reduce row previous multiple =>
      decide (previous < row ∧ row < size ∧ multiple ≠ 0)
  | .swap row => decide (0 < row ∧ row < size)

def applyStep (basis : Array (Array Int)) : Step → Array (Array Int)
  | .reduce row previous multiple =>
      let older := basis[previous]!
      let changed := basis[row]!.mapIdx fun column value =>
        value - multiple * older[column]!
      basis.set! row changed
  | .swap row =>
      let current := basis[row]!
      let previous := basis[row - 1]!
      (basis.set! row previous).set! (row - 1) current

def replay (basis : Array (Array Int)) (steps : List Step) :
    Array (Array Int) :=
  steps.foldl applyStep basis

theorem replay_append (basis : Array (Array Int)) (front back : List Step) :
    replay basis (front ++ back) = replay (replay basis front) back := by
  simp [replay, List.foldl_append]

end Cryptopals.LllRowReplay62
