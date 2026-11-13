import EuclideanWorkBound
import Mathlib.Data.Nat.Prime.Defs
import Mathlib.Data.Nat.Sqrt
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! The actual manual trial-prime while loop. Python multiplies in its
guard; C# divides to avoid fixed-width multiplication overflow. Every
divisor, first rejection, increment and final guard has a paid report.
Termination is proved from the actual cursor; no fuel or prime oracle.
Raw signed input is rejected before conversion to the natural loop. -/
namespace Cryptopals.SchoofTrialPrimeProgram

open EuclideanWorkBound

def active (csharp : Bool) (value divisor : Nat) : Prop :=
  if csharp then divisor ≤ value/divisor else divisor*divisor ≤ value

instance (csharp : Bool) (value divisor : Nat) : Decidable (active csharp value divisor) := by
  unfold active
  infer_instance

theorem active_iff (csharp : Bool) (value divisor : Nat) (positive : 0 < divisor) :
    active csharp value divisor ↔ divisor ≤ value.sqrt := by
  cases csharp with
  | false => exact Nat.le_sqrt.symm
  | true => exact (Nat.le_div_iff_mul_le positive).trans Nat.le_sqrt.symm

theorem active_le_value (csharp : Bool) (value divisor : Nat) (two : 2 ≤ divisor)
    (running : active csharp value divisor) : divisor ≤ value :=
  ((active_iff csharp value divisor (by omega)).mp running).trans (Nat.sqrt_le_self value)

def guardCost (csharp : Bool) (value divisor : Nat) : Nat :=
  if csharp then divisionCharge value divisor+divisionCharge divisor (value/divisor)+3
  else divisionCharge divisor divisor+divisionCharge (divisor*divisor) value+3

def remainderCost (value divisor : Nat) : Nat := divisionCharge value divisor+3
def incrementCost (divisor : Nat) : Nat := divisionCharge divisor 1+2

structure Report where
  prime : Bool
  factor : Option Nat
  cursor : Nat
  tests : Nat
  increments : Nat
  work : Nat

def loop (csharp : Bool) (value divisor : Nat) (two : 2 ≤ divisor) : Report :=
  let checked := guardCost csharp value divisor
  if running : active csharp value divisor then
    let paid := checked+remainderCost value divisor
    if value%divisor = 0 then ⟨false, some divisor, divisor, 1, 0, paid+1⟩
    else
      let later := loop csharp value (divisor+1) (by omega)
      { later with
        tests := later.tests+1
        increments := later.increments+1
        work := paid+incrementCost divisor+later.work+3 }
  else ⟨true, none, divisor, 0, 0, checked+1⟩
termination_by value+1-divisor
decreasing_by have within := active_le_value csharp value divisor two running; omega

def rawGuardCost (value : Int) : Nat := (value.natAbs.size+3)^2

def compute (csharp : Bool) (value : Int) : Report :=
  let paid := rawGuardCost value
  if value < 2 then ⟨false, none, 2, 0, 0, paid+1⟩
  else
    let result := loop csharp value.toNat 2 (by decide)
    { result with work := paid+result.work+3 }

theorem rejected_below_two (csharp : Bool) (value : Int) (small : value < 2) :
    compute csharp value = ⟨false, none, 2, 0, 0, rawGuardCost value+1⟩ := by
  simp only [compute, small, ↓reduceIte]

end Cryptopals.SchoofTrialPrimeProgram
