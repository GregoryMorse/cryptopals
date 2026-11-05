import SEAAtkinScalarPowerWork
import SEAAtkinDivisorWork

set_option autoImplicit false
set_option Elab.async false

/-! The actual `any` proper-divisor traversal: a scalar quotient power
rejects immediately; every reached quotient has a fresh matrix power and
the full short-circuit scalar test. No ideal prime-divisor oracle is used
by the public caller, which supplies the executed shrinking list. -/
namespace Cryptopals.SEAAtkinCandidateProperWork

open SchoofCrtStepWork SEAAtkinMatrixWork

structure Report where
  passed : Bool
  work : Nat
  checks : Nat

def controlCost (order divisor remaining : Nat) : Nat := charge (order : Int) (divisor : Int)+
  charge ((order/divisor : Nat) : Int) 0+charge (remaining : Int) 1+8

def scan (host : Bool) (ell : Nat) (base : Value) (order : Nat) : List Nat→Report
  | [] => ⟨true,1,0⟩
  | divisor::rest =>
      let tested := SEAAtkinScalarPowerWork.compute host ell base (order/divisor)
      if tested.value then ⟨false,tested.work+controlCost order divisor rest.length+2,1⟩ else
        let later := scan host ell base order rest
        ⟨later.passed,tested.work+controlCost order divisor rest.length+later.work+2,later.checks+1⟩

def controlHeight (order : Nat) : Nat := order.size+order.size.size+4
def controlBudget (order : Nat) : Nat := 3*(2*controlHeight order+1)^2+8
def unitBudget (ell order : Nat) : Nat := SEAAtkinScalarPowerWork.budget ell ell.size order.size+controlBudget order+2

attribute [local irreducible] SEAAtkinScalarPowerWork.compute SEAAtkinScalarPowerWork.budget

theorem control_cost (order divisor remaining : Nat) (hd : divisor≤order) (hr : remaining≤order.size) :
    controlCost order divisor remaining≤controlBudget order := by
  let h := controlHeight order
  have ho : (order : Int).natAbs.size≤h := by simp only [Int.natAbs_natCast]; unfold h controlHeight; omega
  have hq : (divisor : Int).natAbs.size≤h := by
    simp only [Int.natAbs_natCast]
    exact (Nat.size_le_size hd).trans (by unfold h controlHeight; omega)
  have he : ((order/divisor : Nat) : Int).natAbs.size≤h := by
    simp only [Int.natAbs_natCast]
    exact (Nat.size_le_size (Nat.div_le_self order divisor)).trans (by unfold h controlHeight; omega)
  have hc : (remaining : Int).natAbs.size≤h := by
    simp only [Int.natAbs_natCast]
    exact (Nat.size_le_size hr).trans (by unfold h controlHeight; omega)
  have first := charge_bound (order : Int) (divisor : Int) h ho hq
  have second := charge_bound ((order/divisor : Nat) : Int) 0 h he (by simp)
  have third := charge_bound (remaining : Int) 1 h hc (by change 1≤h; unfold h controlHeight; omega)
  unfold controlCost controlBudget
  change _≤3*(2*h+1)^2+8
  omega

theorem checks_bound (host : Bool) (ell : Nat) (base : Value) (order : Nat) (divisors : List Nat) :
    (scan host ell base order divisors).checks≤divisors.length := by
  induction divisors with
  | nil => exact Nat.le_refl _
  | cons divisor rest ih =>
      rw [scan]
      split
      · simp only [List.length_cons]; omega
      · exact Nat.add_le_add_right ih 1

theorem passed_iff (host : Bool) (ell : Nat) (base : Value) (order : Nat) (divisors : List Nat) :
    (scan host ell base order divisors).passed=true ↔
      ∀ q∈divisors,(SEAAtkinScalarPowerWork.compute host ell base (order/q)).value≠true := by
  induction divisors with
  | nil => simp [scan]
  | cons divisor rest ih =>
      rw [scan]
      split
      · rename_i scalar
        change false=true ↔ _
        constructor
        · intro impossible; cases impossible
        · intro all; exact False.elim (all divisor List.mem_cons_self scalar)
      · rename_i nonscalar
        change (scan host ell base order rest).passed=true ↔ _
        rw [ih]
        constructor
        · intro all q member
          rcases List.mem_cons.mp member with same | later
          · subst q; exact nonscalar
          · exact all q later
        · intro all q member; exact all q (List.mem_cons_of_mem divisor member)

theorem complete_cost (host : Bool) (ell : Nat) (large : 1<ell) (base : Value) (bounded : Bounded ell.size base)
    (order : Nat) (divisors : List Nat) (within : ∀ q∈divisors,q≤order) (count : divisors.length≤order.size) :
    (scan host ell base order divisors).work≤(scan host ell base order divisors).checks*unitBudget ell order+1 := by
  induction divisors with
  | nil => simp only [scan,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons divisor rest ih =>
      let tested := SEAAtkinScalarPowerWork.compute host ell base (order/divisor)
      have power : tested.work≤SEAAtkinScalarPowerWork.budget ell ell.size order.size :=
        SEAAtkinScalarPowerWork.complete_cost host ell ell.size order.size (order/divisor) large base bounded
          (Nat.size_le_size (Nat.div_le_self order divisor))
      have control := control_cost order divisor rest.length (within divisor List.mem_cons_self)
        (by simp only [List.length_cons] at count; omega)
      have future := ih (fun q member => within q (List.mem_cons_of_mem divisor member))
        (by simp only [List.length_cons] at count; omega)
      rw [scan]
      split
      · change tested.work+controlCost order divisor rest.length+2≤1*unitBudget ell order+1
        unfold unitBudget
        omega
      · let tail := scan host ell base order rest
        have later : tail.work≤tail.checks*unitBudget ell order+1 := future
        change tested.work+controlCost order divisor rest.length+tail.work+2≤(tail.checks+1)*unitBudget ell order+1
        rw [Nat.add_mul,Nat.one_mul]
        unfold unitBudget at *
        omega

theorem original_count_cost (host : Bool) (ell : Nat) (large : 1<ell) (base : Value) (bounded : Bounded ell.size base)
    (order : Nat) (divisors : List Nat) (within : ∀ q∈divisors,q≤order) (count : divisors.length≤order.size) :
    (scan host ell base order divisors).work≤divisors.length*unitBudget ell order+1 := by
  have actual := complete_cost host ell large base bounded order divisors within count
  have scaled := Nat.mul_le_mul_right (unitBudget ell order) (checks_bound host ell base order divisors)
  omega

end Cryptopals.SEAAtkinCandidateProperWork
