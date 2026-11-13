import SchoofOddSelectorMeaning
import SchoofSelectorUniformPrices

set_option autoImplicit false
set_option Elab.async false

/-! Complete actual odd-selector arithmetic, summed once along its
source fuel. Public prices use original target/cutoff/capacity only;
all abandoned search and copied output work is retained. -/
namespace Cryptopals.SchoofOddSelectorWork

open SchoofOddSelectorProgram SchoofOddSelectorDomain SchoofSelectorUniformPrices

def budget (csharp : Bool) (field target cutoff : Nat) : Nat :=
  fieldGuardCost field+targetGuardCost target+setupCost csharp target+
    fuel target*stepPrice csharp field target cutoff (fuel target)+terminalPrice target cutoff (fuel target)+3

attribute [local irreducible] loop SchoofNextAuxiliaryProgram.compute auxiliaryPrice stepPrice terminalPrice

theorem loop_complete_cost (csharp : Bool) (field target cutoff capacity remaining previous modulus count : Nat)
    (domain : Domain field target cutoff previous modulus)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 4*cutoff ≤ 2147483647) (capacityBound : count+remaining ≤ capacity) :
    (loop csharp field target capacity remaining previous modulus count).work ≤
      remaining*stepPrice csharp field target cutoff capacity+terminalPrice target cutoff capacity := by
  induction remaining generalizing previous modulus count with
  | zero =>
      have checked := checked_cost field target cutoff previous modulus capacity count domain (by omega)
      have terminal := terminal_cost field target cutoff previous modulus capacity count domain (by omega)
      rw [loop]
      split
      · simpa only [Nat.zero_mul, Nat.zero_add] using terminal
      · simp only [Nat.zero_mul, Nat.zero_add]
        change testCost modulus target+counterCost count capacity+1 ≤ terminalPrice target cutoff capacity
        unfold terminalPrice
        omega
  | succ remaining ih =>
      have terminal := terminal_cost field target cutoff previous modulus capacity count domain (by omega)
      rw [loop]
      dsimp only
      split
      · change testCost modulus target+counterCost count capacity+copyCost count+2 ≤
          (remaining+1)*stepPrice csharp field target cutoff capacity+terminalPrice target cutoff capacity
        omega
      · rename_i narrow
        obtain ⟨prime, returned, _, _, _, _, _, next⟩ := advance csharp field target cutoff previous modulus domain wide (by omega) room
        have paid := step_cost csharp field target cutoff previous modulus capacity count prime domain (by omega) next.within
        have later := ih prime (modulus*prime) (count+1) next (by omega)
        simp only [returned]
        rw [Nat.add_mul, Nat.one_mul]
        omega

theorem complete_cost (csharp : Bool) (field target cutoff : Nat) (cutoffLarge : 2 ≤ cutoff)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 4*cutoff ≤ 2147483647) :
    (compute csharp field target).work ≤ budget csharp field target cutoff := by
  have scanned := loop_complete_cost csharp field target cutoff (fuel target) (fuel target) 2 1 0
    (initial field target cutoff cutoffLarge) wide room (by omega)
  unfold compute
  split
  · dsimp only [budget]
    omega
  · dsimp only
    split <;> dsimp only [budget] <;> omega

end Cryptopals.SchoofOddSelectorWork
