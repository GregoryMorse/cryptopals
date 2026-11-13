import SchoofTrialPrimeHost

set_option autoImplicit false
set_option Elab.async false

/-! The hosts' actual bounded first-success candidate loop. Every failed
manual trial call is paid. C# checked doubling precedes cursor setup;
Python additionally constructs its exclusive range endpoint. No ideal
prime stream, unbounded search callback or artificial fuel is supplied. -/
namespace Cryptopals.SchoofNextPrimeProgram

open EuclideanWorkBound

inductive Failure where
  | invalid | overflow | exhausted
  deriving DecidableEq

structure Report where
  result : Except Failure Nat
  cursor : Nat
  tested : Nat
  work : Nat

def testCost (upper current : Nat) : Nat := divisionCharge current upper+2
def incrementCost (current : Nat) : Nat := divisionCharge current 1+2

def scan (csharp : Bool) (upper current : Nat) : Report :=
  let checked := testCost upper current
  if running : current ≤ upper then
    let trial := SchoofTrialPrimeProgram.compute csharp (current : Int)
    let paid := checked+trial.work+2
    if trial.prime then ⟨.ok current, current, 1, paid+1⟩
    else
      let later := scan csharp upper (current+1)
      { later with
        tested := later.tested+1
        work := paid+incrementCost current+later.work+2 }
  else ⟨.error .exhausted, current, 0, checked+1⟩
termination_by upper+1-current
decreasing_by omega

def rawGuardCost (previous : Int) : Nat := (previous.natAbs.size+3)^2
def doublingCost (previous : Nat) : Nat := divisionCharge 2 previous+2
def setupCost (csharp : Bool) (previous : Nat) : Nat :=
  divisionCharge previous 1+(if csharp then 0 else divisionCharge (2*previous) 1+2)+5

def compute (csharp : Bool) (previous : Int) : Report :=
  let entry := rawGuardCost previous
  if previous < 1 then ⟨.error .invalid, 0, 0, entry+1⟩
  else
    let value := previous.toNat
    let paid := entry+doublingCost value
    if csharp = true ∧ 2147483647 < 2*value then
      ⟨.error .overflow, 0, 0, paid+2⟩
    else
      let result := scan csharp (2*value) (value+1)
      { result with work := paid+setupCost csharp value+result.work+3 }

theorem rejected_previous (csharp : Bool) (previous : Int) (invalid : previous < 1) :
    compute csharp previous = ⟨.error .invalid, 0, 0, rawGuardCost previous+1⟩ := by
  simp only [compute, invalid, ↓reduceIte]

theorem checked_overflow (previous : Int) (positive : 1 ≤ previous) (overflow : 2147483647 < 2*previous.toNat) :
    (compute true previous).result = .error .overflow ∧
      (compute true previous).tested = 0 ∧
      (compute true previous).work = rawGuardCost previous+doublingCost previous.toNat+2 := by
  have valid : ¬ previous < 1 := by omega
  simp only [compute, valid, ↓reduceIte, overflow, and_self]

end Cryptopals.SchoofNextPrimeProgram
