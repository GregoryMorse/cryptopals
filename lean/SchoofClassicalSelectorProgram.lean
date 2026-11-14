import SchoofClassicalPrimeProducts
import SchoofCounterSelectionWork

set_option autoImplicit false
set_option Elab.async false

/-! Leading-two while traversal with actual raw bounded NextPrime reports.
The proof-only recursion allowance is derived from the original target;
its exhaustion is later proved unreachable. It adds no native fuel test.
Product/residue arithmetic belongs to the existing CRT-step price; work
here is exactly selection administration plus the reached prime searches. -/
namespace Cryptopals.SchoofClassicalSelectorProgram

open SchoofNextPrimeProgram (Failure)
open SchoofCounterSelectionWork (testCost candidateCost incrementCost)

structure Report where
  result : Except Failure (List Nat)
  current : Nat
  modulus : Nat
  appended : Nat
  skipped : Nat
  visited : List Nat
  tested : Nat
  searchWork : Nat
  work : Nat

def remaining (field current : Nat) : Nat := if current ≤ field then 1 else 0

def loop (csharp : Bool) (field target : Nat) : Nat → Nat → Nat → Nat → Report
  | fuel, current, modulus, count =>
      let checked := testCost modulus target
      if 2*target < modulus then ⟨.ok [], current, modulus, 0, 0, [], 0, 0, checked⟩
      else match fuel with
      | 0 => ⟨.error .exhausted, current, modulus, 0, 0, [], 0, 0, checked+1⟩
      | allowance+1 =>
          let same := current = field
          let nextModulus := if same then modulus else modulus*current
          let nextCount := if same then count else count+1
          let paid := checked+candidateCost field current false count 0+
            (if same then 4 else incrementCost count+6)
          let next := SchoofNextPrimeProgram.compute csharp (current : Int)
          match next.result with
          | .error reason =>
              ⟨.error reason, current, nextModulus, (if same then 0 else 1),
                (if same then 1 else 0), [current], next.tested, next.work, paid+next.work+1⟩
          | .ok prime =>
              let later := loop csharp field target allowance prime nextModulus nextCount
              ⟨(if same then later.result else later.result.map (current :: ·)),
                later.current, later.modulus, later.appended+(if same then 0 else 1),
                later.skipped+(if same then 1 else 0), current :: later.visited,
                next.tested+later.tested, next.work+later.searchWork, paid+next.work+later.work⟩

def allowance (target : Nat) : Nat := (2*target).size+1

def compute (csharp : Bool) (field target : Nat) : Report :=
  loop csharp field target (allowance target) 2 1 0

theorem allowance_positive (target : Nat) : 0 < allowance target := by
  unfold allowance
  omega

theorem stopped (csharp : Bool) (field target fuel current modulus count : Nat) (wide : 2*target < modulus) :
    loop csharp field target fuel current modulus count = ⟨.ok [], current, modulus, 0, 0, [], 0, 0, testCost modulus target⟩ := by
  rw [loop.eq_def]
  dsimp only
  rw [ite_eq_left wide]

end Cryptopals.SchoofClassicalSelectorProgram
