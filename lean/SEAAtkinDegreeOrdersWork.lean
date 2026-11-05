import SEAAtkinDegreeDivisorBounds

set_option autoImplicit false
set_option Elab.async false

/-! The complete finite order traversal. Nondividing orders skip the
Frobenius call. A dividing order with a different array retains its
extended cache. The first matching order alone factors and checks proper
suborders, returning None immediately if any such check fails. -/
namespace Cryptopals.SEAAtkinDegreeOrdersWork

open SEAAtkinDegreeInput SEAAtkinFrobeniusSeedWork SEAAtkinDegreePrices

structure Report where
  state : Runtime
  value : Option Nat
  cost : Nat
  extensions : Nat
  rounds : Nat
  orderCalls : Nat
  properChecks : Nat
  factorizations : Nat

def guardCost (ell order : Nat) : Nat := SchoofSchoolbookWork.charge (order : Int) ((ell+1 : Nat) : Int)+
  SchoofSchoolbookWork.charge ((ell+1 : Nat) : Int) (order : Int)+SchoofSchoolbookWork.charge (((ell+1)%order : Nat) : Int) 0+6
def advanceCost (order : Nat) : Nat := SchoofSchoolbookWork.charge (order : Int) 1+SchoofSchoolbookWork.charge ((order+1 : Nat) : Int) 0+4
def terminalCost (ell : Nat) : Nat := SchoofSchoolbookWork.charge ((ell+2 : Nat) : Int) ((ell+1 : Nat) : Int)+3

noncomputable def scan (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) : List Nat→Runtime→Report
  | [],state => ⟨state,none,terminalCost ell,0,0,0,0,0⟩
  | order::rest,state =>
      if (ell+1)%order=0 then
        let power := SEAAtkinDegreeCacheWork.call host p ell input level shape order state
        if equalCells power.value x then
          let factors := SEAAtkinDivisorPrograms.compute host order
          let proper := SEAAtkinDegreeProperWork.scan host p ell input level shape order factors.factors power.state
          ⟨proper.state,(if proper.passed then some order else none),guardCost ell order+power.cost+
            comparisonCost power.value x+factors.work+proper.cost+7,power.extensions+proper.extensions,
            1,1,proper.checks,1⟩
        else
          let later := scan host p ell input level shape rest power.state
          ⟨later.state,later.value,guardCost ell order+power.cost+comparisonCost power.value x+
            advanceCost order+later.cost+3,power.extensions+later.extensions,later.rounds+1,later.orderCalls+1,
            later.properChecks,later.factorizations⟩
      else
        let later := scan host p ell input level shape rest state
        ⟨later.state,later.value,guardCost ell order+advanceCost order+later.cost+3,later.extensions,
          later.rounds+1,later.orderCalls,later.properChecks,later.factorizations⟩

def outerBudget (host : Bool) (p ell : Nat) : Nat := 5*natUnit (ell+1)+
  SEAAtkinDegreeCacheWork.callBudget host p ell+comparisonBudget p (ell+1)+17
def extraBudget (host : Bool) (p ell : Nat) : Nat := SEAAtkinDivisorWork.budget (ell+1)+
  (SEAAtkinDegreeCacheWork.cap ell-1)*SEAAtkinDegreeProperWork.checkBudget host p ell+1
def terminalBudget (ell : Nat) : Nat := natUnit (ell+1)+3

attribute [local irreducible] SEAAtkinDegreeCacheWork.call SEAAtkinDegreeCacheWork.callBudget SEAAtkinDegreeCacheWork.growthBudget
attribute [local irreducible] SEAAtkinDegreeProperWork.scan SEAAtkinDegreeProperWork.checkBudget
attribute [local irreducible] SEAAtkinDivisorPrograms.compute SEAAtkinDivisorWork.budget

theorem guard_cost (ell order : Nat) (within : order≤ell+1) : guardCost ell order≤3*natUnit (ell+1)+6 := by
  have first := nat_charge (ell+1) order (ell+1) (by omega) (by omega)
  have second := nat_charge (ell+1) (ell+1) order (by omega) (by omega)
  have remBound := Nat.mod_le (ell+1) order
  have third : SchoofSchoolbookWork.charge (((ell+1)%order : Nat) : Int) (0 : Int)≤natUnit (ell+1) :=
    nat_charge (ell+1) ((ell+1)%order) 0 (by omega) (by omega)
  unfold guardCost
  omega

theorem advance_cost (ell order : Nat) (within : order≤ell+1) : advanceCost order≤2*natUnit (ell+1)+4 := by
  have first : SchoofSchoolbookWork.charge order (1 : Int)≤natUnit (ell+1) := nat_charge (ell+1) order 1 (by omega) (by omega)
  have second : SchoofSchoolbookWork.charge ((order+1 : Nat) : Int) (0 : Int)≤natUnit (ell+1) := nat_charge (ell+1) (order+1) 0 (by omega) (by omega)
  unfold advanceCost
  omega

theorem terminal_cost (ell : Nat) : terminalCost ell≤terminalBudget ell := by
  exact Nat.add_le_add_right (nat_charge (ell+1) (ell+2) (ell+1) (by omega) (by omega)) 3

theorem rounds_bound (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (orders : List Nat) (state : Runtime) :
    (scan host p ell input level shape orders state).rounds≤orders.length := by
  induction orders generalizing state with
  | nil => exact Nat.le_refl _
  | cons order rest ih =>
      rw [scan]
      split
      · dsimp only
        split
        · simp only [List.length_cons]; omega
        · exact Nat.add_le_add_right (ih _) 1
      · exact Nat.add_le_add_right (ih _) 1

theorem order_calls_bound (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (orders : List Nat) (state : Runtime) :
    (scan host p ell input level shape orders state).orderCalls≤(scan host p ell input level shape orders state).rounds := by
  induction orders generalizing state with
  | nil => exact Nat.le_refl _
  | cons order rest ih =>
      rw [scan]
      split
      · dsimp only
        split
        · exact Nat.le_refl _
        · exact Nat.add_le_add_right (ih _) 1
      · exact (ih _).trans (Nat.le_add_right _ _)

theorem factorization_bound (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (orders : List Nat) (state : Runtime) :
    (scan host p ell input level shape orders state).factorizations≤1 := by
  induction orders generalizing state with
  | nil => exact Nat.zero_le _
  | cons order rest ih =>
      rw [scan]
      split
      · dsimp only
        split
        · exact Nat.le_refl _
        · exact ih _
      · exact ih _

theorem proper_checks_bound (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (orders : List Nat) (state : Runtime)
    (within : ∀ order∈orders,order≤ell+1) :
    (scan host p ell input level shape orders state).properChecks≤SEAAtkinDegreeCacheWork.cap ell-1 := by
  induction orders generalizing state with
  | nil => exact Nat.zero_le _
  | cons order rest ih =>
      rw [scan]
      split
      · dsimp only
        split
        · exact (SEAAtkinDegreeProperWork.checks_bound host p ell input level shape order _ _).trans
            (SEAAtkinDegreeDivisorBounds.factor_count host ell order (within order List.mem_cons_self))
        · exact ih _ (fun n member => within n (List.mem_cons_of_mem order member))
      · exact ih _ (fun n member => within n (List.mem_cons_of_mem order member))

theorem extensions_balance (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (orders : List Nat) (state : Runtime) :
    (scan host p ell input level shape orders state).state.powers.length=
      state.powers.length+(scan host p ell input level shape orders state).extensions := by
  induction orders generalizing state with
  | nil => simp only [scan,Nat.add_zero]
  | cons order rest ih =>
      let power := SEAAtkinDegreeCacheWork.call host p ell input level shape order state
      have first : power.state.powers.length=state.powers.length+power.extensions :=
        SEAAtkinDegreeCacheWork.extensions_balance host p ell input level shape order state
      have later := ih power.state
      have proper := SEAAtkinDegreeProperWork.extensions_balance host p ell input level shape order
        (SEAAtkinDivisorPrograms.compute host order).factors power.state
      rw [scan]
      split
      · dsimp only
        split
        · let checked := SEAAtkinDegreeProperWork.scan host p ell input level shape order
            (SEAAtkinDivisorPrograms.compute host order).factors power.state
          have checkedBalance : checked.state.powers.length=power.state.powers.length+checked.extensions := proper
          change checked.state.powers.length=state.powers.length+(power.extensions+checked.extensions)
          omega
        · let tail := scan host p ell input level shape rest power.state
          have tailBalance : tail.state.powers.length=power.state.powers.length+tail.extensions := later
          change tail.state.powers.length=state.powers.length+(power.extensions+tail.extensions)
          omega
      · exact ih state

end Cryptopals.SEAAtkinDegreeOrdersWork
