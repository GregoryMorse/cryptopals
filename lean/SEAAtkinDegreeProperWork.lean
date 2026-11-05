import SEAAtkinDegreeCacheWork
import SEAAtkinDegreeFixedWork

set_option autoImplicit false
set_option Elab.async false

/-! The reached proper-suborder loop, including immediate rejection.
Every tested quotient executes a fresh Frobenius call and fixed-point
gcd; both quotient caches are retained for the next reached divisor. -/
namespace Cryptopals.SEAAtkinDegreeProperWork

open SEAAtkinDegreeInput SEAAtkinFrobeniusSeedWork SEAAtkinDegreePrices

structure Report where
  state : Runtime
  passed : Bool
  cost : Nat
  extensions : Nat
  checks : Nat

def controlCost (order divisor remaining : Nat) : Nat := SchoofSchoolbookWork.charge order divisor+
  SchoofSchoolbookWork.charge remaining 1+SchoofSchoolbookWork.charge divisor 0+8

noncomputable def scan (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (order : Nat) : List Nat→Runtime→Report
  | [],state => ⟨state,true,1,0,0⟩
  | divisor::rest,state =>
      let power := SEAAtkinDegreeCacheWork.call host p ell input level shape (order/divisor) state
      let fixed := SEAAtkinDegreeFixedWork.compute host p ell input shape power.value
      if fixed.passed then
        let later := scan host p ell input level shape order rest power.state
        ⟨later.state,later.passed,power.cost+fixed.cost+controlCost order divisor rest.length+later.cost+2,
          power.extensions+later.extensions,later.checks+1⟩
      else ⟨power.state,false,power.cost+fixed.cost+controlCost order divisor rest.length+2,power.extensions,1⟩

def checkBudget (host : Bool) (p ell : Nat) : Nat := SEAAtkinDegreeCacheWork.callBudget host p ell+
  SEAAtkinDegreeFixedWork.budget p ell+3*natUnit (ell+1)+10

attribute [local irreducible] SEAAtkinDegreeCacheWork.call SEAAtkinDegreeCacheWork.callBudget SEAAtkinDegreeCacheWork.growthBudget
attribute [local irreducible] SEAAtkinDegreeFixedWork.compute SEAAtkinDegreeFixedWork.budget

theorem control_cost (ell order divisor remaining : Nat) (ho : order≤ell+1) (hd : divisor≤ell+1) (hr : remaining≤ell+1) :
    controlCost order divisor remaining≤3*natUnit (ell+1)+8 := by
  have a := nat_charge (ell+1) order divisor (by omega) (by omega)
  have b : SchoofSchoolbookWork.charge remaining (1 : Int)≤natUnit (ell+1) := nat_charge (ell+1) remaining 1 (by omega) (by omega)
  have c : SchoofSchoolbookWork.charge divisor (0 : Int)≤natUnit (ell+1) := nat_charge (ell+1) divisor 0 (by omega) (by omega)
  unfold controlCost
  omega

theorem checks_bound (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (order : Nat) (divisors : List Nat) (state : Runtime) :
    (scan host p ell input level shape order divisors state).checks≤divisors.length := by
  induction divisors generalizing state with
  | nil => exact Nat.le_refl _
  | cons divisor rest ih =>
      rw [scan]
      split
      · exact Nat.add_le_add_right (ih _) 1
      · simp only [List.length_cons]; omega

theorem extensions_balance (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (order : Nat) (divisors : List Nat) (state : Runtime) :
    (scan host p ell input level shape order divisors state).state.powers.length=
      state.powers.length+(scan host p ell input level shape order divisors state).extensions := by
  induction divisors generalizing state with
  | nil => simp only [scan,Nat.add_zero]
  | cons divisor rest ih =>
      let power := SEAAtkinDegreeCacheWork.call host p ell input level shape (order/divisor) state
      have first : power.state.powers.length=state.powers.length+power.extensions :=
        SEAAtkinDegreeCacheWork.extensions_balance host p ell input level shape (order/divisor) state
      have later := ih power.state
      rw [scan]
      split
      · change (scan host p ell input level shape order rest power.state).state.powers.length=
          state.powers.length+(power.extensions+(scan host p ell input level shape order rest power.state).extensions)
        omega
      · exact first

theorem closed (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (order : Nat) (divisors : List Nat) (state : Runtime)
    (orderBound : order≤ell+1) (divisorBound : ∀ divisor∈divisors,divisor≤ell+1) (countBound : divisors.length≤ell+1)
    (safe : BoundedRuntime p (ell+1) state) (length : state.powers.length≤SEAAtkinDegreeCacheWork.cap ell) :
    BoundedRuntime p (ell+1) (scan host p ell input level shape order divisors state).state ∧
      (scan host p ell input level shape order divisors state).state.powers.length≤SEAAtkinDegreeCacheWork.cap ell ∧
        (scan host p ell input level shape order divisors state).cost≤
          (scan host p ell input level shape order divisors state).extensions*SEAAtkinDegreeCacheWork.growthBudget host p ell+
            (scan host p ell input level shape order divisors state).checks*checkBudget host p ell+1 := by
  induction divisors generalizing state with
  | nil =>
      simp only [scan,Nat.zero_mul,Nat.zero_add]
      exact ⟨safe,length,Nat.le_refl _⟩
  | cons divisor rest ih =>
      let power := SEAAtkinDegreeCacheWork.call host p ell input level shape (order/divisor) state
      let fixed := SEAAtkinDegreeFixedWork.compute host p ell input shape power.value
      have first := SEAAtkinDegreeCacheWork.closed host p ell input level shape (order/divisor)
        ((Nat.div_le_self order divisor).trans orderBound) state safe length
      have fixedCost : fixed.cost≤SEAAtkinDegreeFixedWork.budget p ell :=
        SEAAtkinDegreeFixedWork.complete_cost host p ell input shape power.value level
          (SEAAtkinDegreeCacheWork.canonical host p ell input level shape (order/divisor) state) first.1.1
      have control := control_cost ell order divisor rest.length orderBound (divisorBound divisor List.mem_cons_self)
        (by simp only [List.length_cons] at countBound; omega)
      have firstCost : power.cost≤power.extensions*SEAAtkinDegreeCacheWork.growthBudget host p ell+
          SEAAtkinDegreeCacheWork.callBudget host p ell := first.2.2.2
      have later := ih power.state (fun q member => divisorBound q (List.mem_cons_of_mem divisor member))
        (by simp only [List.length_cons] at countBound; omega) first.2.1 first.2.2.1
      rw [scan]
      split
      · refine ⟨later.1,later.2.1,?_⟩
        let tail := scan host p ell input level shape order rest power.state
        have laterCost : tail.cost≤tail.extensions*SEAAtkinDegreeCacheWork.growthBudget host p ell+tail.checks*checkBudget host p ell+1 := later.2.2
        change power.cost+fixed.cost+controlCost order divisor rest.length+tail.cost+2≤
          (power.extensions+tail.extensions)*SEAAtkinDegreeCacheWork.growthBudget host p ell+(tail.checks+1)*checkBudget host p ell+1
        simp only [Nat.add_mul,Nat.one_mul]
        unfold checkBudget at *
        omega
      · refine ⟨first.2.1,first.2.2.1,?_⟩
        change power.cost+fixed.cost+controlCost order divisor rest.length+2≤
          power.extensions*SEAAtkinDegreeCacheWork.growthBudget host p ell+1*checkBudget host p ell+1
        unfold checkBudget
        omega

end Cryptopals.SEAAtkinDegreeProperWork
