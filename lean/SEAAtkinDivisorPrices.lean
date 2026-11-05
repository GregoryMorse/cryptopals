import SchoofCrtStepWork
import Mathlib.Data.Nat.Size

set_option autoImplicit false
set_option Elab.async false

/-! Literal natural-integer prices for shrinking trial division. The
Python square guard and C# quotient guard are priced independently. -/
namespace Cryptopals.SEAAtkinDivisorPrices

def charge (left right : Nat) : Nat := SchoofCrtStepWork.charge (left : Int) (right : Int)

def unit (bits : Nat) : Nat := (2*bits+1)^2

theorem charge_bound (left right bits : Nat) (hl : left.size≤bits) (hr : right.size≤bits) :
    charge left right≤unit bits :=
  SchoofCrtStepWork.charge_bound left right bits (by simpa only [Int.natAbs_natCast] using hl)
    (by simpa only [Int.natAbs_natCast] using hr)

def running (csharp : Bool) (value divisor : Nat) : Prop :=
  if csharp then divisor≤value/divisor else divisor*divisor≤value

instance (csharp : Bool) (value divisor : Nat) : Decidable (running csharp value divisor) :=
  by unfold running; infer_instance

theorem running_iff (csharp : Bool) (value divisor : Nat) (positive : 0<divisor) :
    running csharp value divisor ↔ divisor*divisor≤value := by
  cases csharp
  · rfl
  · exact Nat.le_div_iff_mul_le positive

theorem running_domain (csharp : Bool) (value divisor : Nat) (lower : 2≤divisor)
    (active : running csharp value divisor) : 0<value ∧ divisor≤value := by
  have square := (running_iff csharp value divisor (by omega)).mp active
  constructor <;> nlinarith

def guardCost (csharp : Bool) (value divisor : Nat) : Nat :=
  if csharp then charge value divisor+charge divisor (value/divisor)+4
  else charge divisor divisor+charge (divisor*divisor) value+4

def guardBudget (bits : Nat) : Nat := 2*unit (2*bits)+4

theorem guard_cost (csharp : Bool) (value divisor bits : Nat) (hv : value.size≤bits) (hd : divisor.size≤bits) :
    guardCost csharp value divisor≤guardBudget bits := by
  have square := SchoofCrtStepWork.product_bits divisor divisor bits bits hd hd
  have quotient := (Nat.size_le_size (Nat.div_le_self value divisor)).trans hv
  have first := charge_bound value divisor (2*bits) (by omega) (by omega)
  have second := charge_bound divisor (value/divisor) (2*bits) (by omega) (by omega)
  have third := charge_bound divisor divisor (2*bits) (by omega) (by omega)
  have fourth := charge_bound (divisor*divisor) value (2*bits) (by omega) (by omega)
  unfold guardCost guardBudget
  cases csharp <;> simp only [Bool.false_eq_true,ite_false,ite_true] <;> omega

def checkCost (value divisor : Nat) : Nat := charge value divisor+charge (value%divisor) 0+4
def checkBudget (bits : Nat) : Nat := 2*unit bits+4

theorem check_cost (value divisor bits : Nat) (hv : value.size≤bits) (hd : divisor.size≤bits) :
    checkCost value divisor≤checkBudget bits := by
  have rem := (Nat.size_le_size (Nat.mod_le value divisor)).trans hv
  have first := charge_bound value divisor bits hv hd
  have second := charge_bound (value%divisor) 0 bits rem (by simp)
  unfold checkCost checkBudget
  omega

def divideCost (value divisor : Nat) : Nat := charge value divisor+charge (value/divisor) 0+4
def divideBudget (bits : Nat) : Nat := 2*unit bits+4

theorem divide_cost (value divisor bits : Nat) (hv : value.size≤bits) (hd : divisor.size≤bits) :
    divideCost value divisor≤divideBudget bits := by
  have quotient := (Nat.size_le_size (Nat.div_le_self value divisor)).trans hv
  have first := charge_bound value divisor bits hv hd
  have second := charge_bound (value/divisor) 0 bits quotient (by simp)
  unfold divideCost divideBudget
  omega

def incrementCost (divisor : Nat) : Nat := charge divisor 1+charge (divisor+1) 0+4
def incrementBudget (bits : Nat) : Nat := 2*unit bits+4

theorem increment_cost (divisor bits : Nat) (positive : 1≤bits) (hd : divisor.size≤bits)
    (next : (divisor+1).size≤bits) : incrementCost divisor ≤ incrementBudget bits := by
  have first := charge_bound divisor 1 bits hd (by simpa only [Nat.size_one] using positive)
  have second := charge_bound (divisor+1) 0 bits next (by simp)
  unfold incrementCost incrementBudget
  omega

def appendCost (value : Nat) : Nat := charge value 0+3
def appendBudget (bits : Nat) : Nat := unit bits+3

theorem append_cost (value bits : Nat) (bounded : value.size≤bits) : appendCost value≤appendBudget bits := by
  have copied := charge_bound value 0 bits bounded (by simp)
  unfold appendCost appendBudget
  omega

def finishCost (value : Nat) : Nat := charge value 1+4+(if 1<value then appendCost value else 0)
def finishBudget (bits : Nat) : Nat := unit bits+4+appendBudget bits

theorem finish_cost (value bits : Nat) (positive : 1≤bits) (bounded : value.size≤bits) :
    finishCost value≤finishBudget bits := by
  have tested := charge_bound value 1 bits bounded (by simpa only [Nat.size_one] using positive)
  have copied := append_cost value bits bounded
  unfold finishCost finishBudget
  split <;> omega

def stripUnit (bits : Nat) : Nat := checkBudget bits+divideBudget bits+2

def outerUnit (bits : Nat) : Nat :=
  guardBudget bits+checkBudget bits+incrementBudget bits+appendBudget bits+stripUnit bits+finishBudget bits+12

end Cryptopals.SEAAtkinDivisorPrices
