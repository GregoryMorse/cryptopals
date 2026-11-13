import SchoofNextPrimeWork

set_option autoImplicit false
set_option Elab.async false

/-! The actual one-time characteristic skip. A second bounded search is
made exactly when the first successful prime equals the characteristic.
Every first/second rejected call and the comparison are retained in work. -/
namespace Cryptopals.SchoofNextAuxiliaryProgram

open SchoofNextPrimeProgram EuclideanWorkBound

structure Report where
  result : Except Failure Nat
  searches : Nat
  work : Nat

def comparisonCost (field prime : Nat) : Nat := divisionCharge prime field+4

def compute (csharp : Bool) (field : Nat) (previous : Int) : Report :=
  let first := SchoofNextPrimeProgram.compute csharp previous
  match first.result with
  | .error reason => ⟨.error reason, 1, first.work+1⟩
  | .ok prime =>
      let paid := first.work+comparisonCost field prime
      if prime = field then
        let second := SchoofNextPrimeProgram.compute csharp (prime : Int)
        ⟨second.result, 2, paid+second.work+3⟩
      else ⟨.ok prime, 1, paid+2⟩

theorem first_error (csharp : Bool) (field : Nat) (previous : Int) (reason : Failure)
    (failed : (SchoofNextPrimeProgram.compute csharp previous).result = .error reason) :
    compute csharp field previous = ⟨.error reason, 1, (SchoofNextPrimeProgram.compute csharp previous).work+1⟩ := by
  simp only [compute, failed]

theorem skipped_exactly (csharp : Bool) (field : Nat) (previous : Int)
    (matched : (SchoofNextPrimeProgram.compute csharp previous).result = .ok field) :
    (compute csharp field previous).result = (SchoofNextPrimeProgram.compute csharp (field : Int)).result ∧
      (compute csharp field previous).searches = 2 ∧
      (compute csharp field previous).work = (SchoofNextPrimeProgram.compute csharp previous).work+
        comparisonCost field field+(SchoofNextPrimeProgram.compute csharp (field : Int)).work+3 := by
  simp only [compute, matched, ↓reduceIte, and_self]

theorem searches_bound (csharp : Bool) (field : Nat) (previous : Int) :
    1 ≤ (compute csharp field previous).searches ∧ (compute csharp field previous).searches ≤ 2 := by
  unfold compute
  dsimp only
  split
  · change 1 ≤ 1 ∧ 1 ≤ 2
    exact ⟨Nat.le_refl _, by decide⟩
  · split
    · change 1 ≤ 2 ∧ 2 ≤ 2
      exact ⟨by decide, Nat.le_refl _⟩
    · change 1 ≤ 1 ∧ 1 ≤ 2
      exact ⟨Nat.le_refl _, by decide⟩

end Cryptopals.SchoofNextAuxiliaryProgram
