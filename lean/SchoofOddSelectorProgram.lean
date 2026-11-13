import SchoofSelectorPrimeProducts

set_option autoImplicit false
set_option Elab.async false

/-! Actual odd-prefix selector: original bit-length fuel, repeated width
test, one-time characteristic skip, append/product/counter work, early
return and the final post-fuel test. The list result is represented by
ordered cons reconstruction; prices retain native append/copy work. -/
namespace Cryptopals.SchoofOddSelectorProgram

open EuclideanWorkBound
open SchoofNextPrimeProgram (Failure)

structure Report where
  result : Except Failure (List Nat)
  previous : Nat
  modulus : Nat
  appended : Nat
  searches : Nat
  tested : Nat
  work : Nat

def testCost (modulus target : Nat) : Nat := divisionCharge 2 target+divisionCharge modulus (2*target)+5
def counterCost (count capacity : Nat) : Nat := divisionCharge count capacity+3
def appendCost (count : Nat) : Nat := count+3
def productCost (modulus prime : Nat) : Nat := divisionCharge modulus prime+3
def incrementCost (count : Nat) : Nat := divisionCharge count 1+2
def copyCost (count : Nat) : Nat := count+2

def loop (csharp : Bool) (field target capacity : Nat) : Nat → Nat → Nat → Nat → Report
  | fuel, previous, modulus, count =>
      let checked := testCost modulus target+counterCost count capacity
      if 2*target < modulus then ⟨.ok [], previous, modulus, 0, 0, 0, checked+copyCost count+2⟩
      else match fuel with
      | 0 => ⟨.error .exhausted, previous, modulus, 0, 0, 0, checked+1⟩
      | remaining+1 =>
          let next := SchoofNextAuxiliaryProgram.compute csharp field (previous : Int)
          let tested := SchoofNextAuxiliaryWork.candidateCount csharp field (previous : Int)
          match next.result with
          | .error reason => ⟨.error reason, previous, modulus, 0, next.searches, tested, checked+next.work+2⟩
          | .ok prime =>
              let later := loop csharp field target capacity remaining prime (modulus*prime) (count+1)
              ⟨later.result.map (prime :: ·), later.previous, later.modulus, later.appended+1,
                next.searches+later.searches, tested+later.tested,
                checked+next.work+appendCost count+productCost modulus prime+incrementCost count+later.work+8⟩

def fuel (target : Nat) : Nat := (2*target).size
def fieldGuardCost (field : Nat) : Nat := divisionCharge field 5+3
def targetGuardCost (target : Nat) : Nat := divisionCharge target 0+3
def setupCost (csharp : Bool) (target : Nat) : Nat :=
  divisionCharge 2 target+(2*target).size+
    (if csharp then divisionCharge (fuel target) 2147483647+2 else 1)+8

def compute (csharp : Bool) (field target : Nat) : Report :=
  if field < 5 then ⟨.error .invalid, 2, 1, 0, 0, 0, fieldGuardCost field+1⟩
  else
    let paid := fieldGuardCost field+targetGuardCost target+setupCost csharp target
    if csharp = true ∧ 2147483647 < fuel target then
      ⟨.error .overflow, 2, 1, 0, 0, 0, paid+2⟩
    else
      let result := loop csharp field target (fuel target) (fuel target) 2 1 0
      { result with work := paid+result.work+3 }

theorem invalid_field (csharp : Bool) (field target : Nat) (invalid : field < 5) :
    (compute csharp field target).result = .error .invalid ∧ (compute csharp field target).appended = 0 := by
  simp only [compute, invalid, ↓reduceIte, and_self]

theorem checked_fuel_overflow (field target : Nat) (valid : 5 ≤ field) (overflow : 2147483647 < fuel target) :
    (compute true field target).result = .error .overflow ∧ (compute true field target).appended = 0 := by
  have allowed : ¬ field < 5 := by omega
  simp only [compute, allowed, overflow, ↓reduceIte, and_self]

end Cryptopals.SchoofOddSelectorProgram
