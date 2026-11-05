import SEAAtkinDegreeOrdersWork

set_option autoImplicit false
set_option Elab.async false

/-! Full all-outcome finite-order price. Only one candidate can reach
factorization/proper-suborder work: its pass or failure terminates the
routine. All rejected orders retain the actual cache-growth potential. -/
namespace Cryptopals.SEAAtkinDegreeOrdersBounds

open SEAAtkinDegreeInput SEAAtkinFrobeniusSeedWork SEAAtkinDegreePrices SEAAtkinDegreeOrdersWork

attribute [local irreducible] SEAAtkinDegreeCacheWork.call SEAAtkinDegreeCacheWork.callBudget SEAAtkinDegreeCacheWork.growthBudget
attribute [local irreducible] SEAAtkinDegreeProperWork.scan SEAAtkinDegreeProperWork.checkBudget
attribute [local irreducible] SEAAtkinDivisorPrograms.compute SEAAtkinDivisorWork.budget

theorem closed (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (orders : List Nat) (state : Runtime)
    (within : ∀ order∈orders,order≤ell+1) (safe : BoundedRuntime p (ell+1) state)
    (length : state.powers.length≤SEAAtkinDegreeCacheWork.cap ell) :
    BoundedRuntime p (ell+1) (scan host p ell input level shape orders state).state ∧
      (scan host p ell input level shape orders state).state.powers.length≤SEAAtkinDegreeCacheWork.cap ell ∧
        (scan host p ell input level shape orders state).cost≤
          (scan host p ell input level shape orders state).extensions*SEAAtkinDegreeCacheWork.growthBudget host p ell+
            orders.length*outerBudget host p ell+extraBudget host p ell+terminalBudget ell := by
  induction orders generalizing state with
  | nil =>
      refine ⟨safe,length,?_⟩
      simp only [scan,List.length_nil,Nat.zero_mul,Nat.zero_add]
      have terminal := terminal_cost ell
      omega
  | cons order rest ih =>
      have orderBound := within order List.mem_cons_self
      have restWithin : ∀ n∈rest,n≤ell+1 := fun n member => within n (List.mem_cons_of_mem order member)
      have guard := guard_cost ell order orderBound
      have advance := advance_cost ell order orderBound
      rw [scan]
      split
      · let power := SEAAtkinDegreeCacheWork.call host p ell input level shape order state
        have first := SEAAtkinDegreeCacheWork.closed host p ell input level shape order orderBound state safe length
        have firstCost : power.cost≤power.extensions*SEAAtkinDegreeCacheWork.growthBudget host p ell+
            SEAAtkinDegreeCacheWork.callBudget host p ell := first.2.2.2
        have compare : comparisonCost power.value x≤comparisonBudget p (ell+1) :=
          comparison_cost p (ell+1) power.value (by omega) first.1
        dsimp only
        split
        · let factors := SEAAtkinDivisorPrograms.compute host order
          let proper := SEAAtkinDegreeProperWork.scan host p ell input level shape order factors.factors power.state
          have count : factors.factors.length≤SEAAtkinDegreeCacheWork.cap ell-1 :=
            SEAAtkinDegreeDivisorBounds.factor_count host ell order orderBound
          have countBound : factors.factors.length≤ell+1 := by
            have size := SEAAtkinDegreeDivisorBounds.size_le_value (ell+1)
            unfold SEAAtkinDegreeCacheWork.cap at count
            omega
          have properClosed := SEAAtkinDegreeProperWork.closed host p ell input level shape order factors.factors power.state
            orderBound (fun q member => SEAAtkinDegreeDivisorBounds.factor_bound host ell order q orderBound member)
            countBound first.2.1 first.2.2.1
          have factorCost : factors.work≤SEAAtkinDivisorWork.budget (ell+1) :=
            SEAAtkinDegreeDivisorBounds.complete_cost host ell order orderBound
          have properCount : proper.checks≤SEAAtkinDegreeCacheWork.cap ell-1 :=
            (SEAAtkinDegreeProperWork.checks_bound host p ell input level shape order factors.factors power.state).trans count
          have properCost : proper.cost≤proper.extensions*SEAAtkinDegreeCacheWork.growthBudget host p ell+
              proper.checks*SEAAtkinDegreeProperWork.checkBudget host p ell+1 := properClosed.2.2
          have copied := Nat.mul_le_mul_right (SEAAtkinDegreeProperWork.checkBudget host p ell) properCount
          refine ⟨properClosed.1,properClosed.2.1,?_⟩
          change guardCost ell order+power.cost+comparisonCost power.value x+factors.work+proper.cost+7≤
            (power.extensions+proper.extensions)*SEAAtkinDegreeCacheWork.growthBudget host p ell+
              (rest.length+1)*outerBudget host p ell+extraBudget host p ell+terminalBudget ell
          simp only [Nat.add_mul,Nat.one_mul]
          unfold outerBudget extraBudget
          omega
        · let later := scan host p ell input level shape rest power.state
          have future := ih power.state restWithin first.2.1 first.2.2.1
          have futureCost : later.cost≤later.extensions*SEAAtkinDegreeCacheWork.growthBudget host p ell+
              rest.length*outerBudget host p ell+extraBudget host p ell+terminalBudget ell := future.2.2
          refine ⟨future.1,future.2.1,?_⟩
          change guardCost ell order+power.cost+comparisonCost power.value x+advanceCost order+later.cost+3≤
            (power.extensions+later.extensions)*SEAAtkinDegreeCacheWork.growthBudget host p ell+
              (rest.length+1)*outerBudget host p ell+extraBudget host p ell+terminalBudget ell
          simp only [Nat.add_mul,Nat.one_mul]
          unfold outerBudget at *
          omega
      · let later := scan host p ell input level shape rest state
        have future := ih state restWithin safe length
        have futureCost : later.cost≤later.extensions*SEAAtkinDegreeCacheWork.growthBudget host p ell+
            rest.length*outerBudget host p ell+extraBudget host p ell+terminalBudget ell := future.2.2
        refine ⟨future.1,future.2.1,?_⟩
        change guardCost ell order+advanceCost order+later.cost+3≤
          later.extensions*SEAAtkinDegreeCacheWork.growthBudget host p ell+
            (rest.length+1)*outerBudget host p ell+extraBudget host p ell+terminalBudget ell
        simp only [Nat.add_mul,Nat.one_mul]
        unfold outerBudget at *
        omega

end Cryptopals.SEAAtkinDegreeOrdersBounds
