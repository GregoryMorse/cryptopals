import SchoofClassicalSelectorMeaning
import SchoofSelectorUniformPrices

set_option autoImplicit false
set_option Elab.async false

/-! Complete original-input selection administration and all raw prime
searches, including the unused final call. Existing CRT-step work owns
the residue append/product arithmetic, so this join does not repay it. -/
namespace Cryptopals.SchoofClassicalSelectorWork

open SchoofClassicalSelectorProgram SchoofClassicalSelectorDomain
open SchoofCounterSelectionWork (testCost candidateCost incrementCost)
open SchoofSelectorUniformPrices (modulusCap fee_mono)

def terminalPrice (target cutoff : Nat) : Nat := testCost (modulusCap target cutoff) target+1

def stepPrice (csharp : Bool) (field target cutoff capacity : Nat) : Nat :=
  testCost (modulusCap target cutoff) target+candidateCost field cutoff false capacity 0+
    incrementCost capacity+6+SchoofNextPrimeWork.budget csharp (cutoff : Int)

def budget (csharp : Bool) (field target cutoff : Nat) : Nat :=
  allowance target*stepPrice csharp field target cutoff (allowance target)+terminalPrice target cutoff

theorem test_cost (field target cutoff current modulus : Nat) (domain : Domain field target cutoff current modulus) :
    testCost modulus target ≤ testCost (modulusCap target cutoff) target := by
  have fee := fee_mono modulus (2*target) (modulusCap target cutoff) (2*target) domain.modulusBound (Nat.le_refl _)
  unfold testCost
  omega

theorem candidate_cost (field current cutoff count capacity : Nat) (within : current ≤ cutoff) :
    candidateCost field current false count 0 ≤ candidateCost field cutoff false capacity 0 := by
  have fee := fee_mono current field cutoff field within (Nat.le_refl _)
  simp only [candidateCost, Bool.false_eq_true, ite_false, Nat.add_zero]
  omega

theorem increment_cost (count capacity : Nat) (within : count ≤ capacity) : incrementCost count ≤ incrementCost capacity := by
  have fee := fee_mono count 1 capacity 1 within (Nat.le_refl _)
  unfold incrementCost
  omega

theorem step_cost (csharp : Bool) (field target cutoff current modulus count capacity : Nat)
    (domain : Domain field target cutoff current modulus) (within : current ≤ cutoff) (countBound : count ≤ capacity) :
    testCost modulus target+candidateCost field current false count 0+
      (if current = field then 4 else incrementCost count+6)+
      (SchoofNextPrimeProgram.compute csharp (current : Int)).work ≤ stepPrice csharp field target cutoff capacity := by
  have test := test_cost field target cutoff current modulus domain
  have read := candidate_cost field current cutoff count capacity within
  have increment := increment_cost count capacity countBound
  have searched := (SchoofNextPrimeWork.complete_cost csharp (current : Int)).trans
    (SchoofNextPrimeWork.budget_mono csharp current cutoff within)
  unfold stepPrice
  split <;> omega

attribute [local irreducible] loop SchoofNextPrimeProgram.compute stepPrice terminalPrice

theorem loop_complete_cost (csharp : Bool) (field target cutoff capacity fuel current modulus count : Nat)
    (domain : Domain field target cutoff current modulus)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 2*cutoff ≤ 2147483647) (countBound : count+fuel ≤ capacity) :
    (loop csharp field target fuel current modulus count).work ≤
      fuel*stepPrice csharp field target cutoff capacity+terminalPrice target cutoff := by
  induction fuel generalizing current modulus count with
  | zero =>
      have tested := test_cost field target cutoff current modulus domain
      rw [loop]
      split <;> simp only [Nat.zero_mul, Nat.zero_add] <;> unfold terminalPrice <;> omega
  | succ fuel ih =>
      have tested := test_cost field target cutoff current modulus domain
      rw [loop]
      dsimp only
      split
      · change testCost modulus target ≤ (fuel+1)*stepPrice csharp field target cutoff capacity+terminalPrice target cutoff
        have terminal : testCost modulus target ≤ terminalPrice target cutoff := by unfold terminalPrice; omega
        omega
      · rename_i narrow
        have consumed := narrow_current field target cutoff current modulus domain wide (by omega)
        obtain ⟨next, returned, _, _, _, nextDomain⟩ := advance csharp field target cutoff current modulus domain wide (by omega) room
        have paid := step_cost csharp field target cutoff current modulus count capacity domain consumed (by omega)
        by_cases same : current = field
        · rw [ite_eq_left same] at nextDomain
          have later := ih next modulus count nextDomain (by omega)
          simp only [returned, ite_eq_left same]
          simp only [ite_eq_left same] at paid
          rw [Nat.add_mul, Nat.one_mul]
          omega
        · rw [ite_eq_right same] at nextDomain
          have later := ih next (modulus*current) (count+1) nextDomain (by omega)
          simp only [returned, ite_eq_right same]
          simp only [ite_eq_right same] at paid
          rw [Nat.add_mul, Nat.one_mul]
          omega

theorem complete_cost (csharp : Bool) (field target cutoff : Nat) (large : 2 ≤ cutoff)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 2*cutoff ≤ 2147483647) :
    (compute csharp field target).work ≤ budget csharp field target cutoff :=
  loop_complete_cost csharp field target cutoff (allowance target) (allowance target) 2 1 0
    (initial field target cutoff large) wide room (by omega)

end Cryptopals.SchoofClassicalSelectorWork
