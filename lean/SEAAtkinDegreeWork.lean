import SEAAtkinDegreeOrdersBounds
import SEAAtkinDegreeSquarefreeWork
import SEAAtkinDegreePreludeWork
import SEAAtkinDegreeShapeWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete guarded equal-factor-degree computation from the original
canonical coefficient array. The squarefree rejection precedes cache
construction; every subsequent rejected order shares the actual cache.
All price bounds below include rejection and exhaustion, not just Some. -/
namespace Cryptopals.SEAAtkinDegreeWork

open SEAAtkinDegreeInput SEAAtkinFrobeniusSeedWork

def orders (ell : Nat) : List Nat := (List.range ell).map (·+2)

structure Report where
  value : Option Nat
  state : Option Runtime
  cost : Nat
  extensions : Nat
  rounds : Nat
  orderCalls : Nat
  properChecks : Nat
  factorizations : Nat

noncomputable def compute (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) : Report :=
  if shape : Shape p ell input then
    let square := SEAAtkinDegreeSquarefreeWork.compute host p ell input shape
    if square.passed then
      let prelude := SEAAtkinDegreePreludeWork.compute host p ell input level shape
      if prelude.passed then
        let scanned := SEAAtkinDegreeOrdersWork.scan host p ell input level shape (orders ell) prelude.state
        ⟨scanned.value,some scanned.state,SEAAtkinDegreeShapeWork.cost ell input.cells+square.cost+prelude.cost+scanned.cost+6,
          scanned.extensions,scanned.rounds,scanned.orderCalls,scanned.properChecks,scanned.factorizations⟩
      else ⟨none,some prelude.state,SEAAtkinDegreeShapeWork.cost ell input.cells+square.cost+prelude.cost+4,0,0,0,0,0⟩
    else ⟨none,none,SEAAtkinDegreeShapeWork.cost ell input.cells+square.cost+3,0,0,0,0,0⟩
  else ⟨none,none,SEAAtkinDegreeShapeWork.cost ell input.cells+2,0,0,0,0,0⟩

def budget (host : Bool) (p ell count : Nat) : Nat := SEAAtkinDegreeShapeWork.budget p ell count+
  SEAAtkinDegreeSquarefreeWork.budget p ell+SEAAtkinDegreePreludeWork.budget host p ell count+
    (SEAAtkinDegreeCacheWork.cap ell-1)*SEAAtkinDegreeCacheWork.growthBudget host p ell+
      ell*SEAAtkinDegreeOrdersWork.outerBudget host p ell+SEAAtkinDegreeOrdersWork.extraBudget host p ell+
        SEAAtkinDegreeOrdersWork.terminalBudget ell+6

attribute [local irreducible] SEAAtkinDegreeSquarefreeWork.compute SEAAtkinDegreeSquarefreeWork.budget
attribute [local irreducible] SEAAtkinDegreePreludeWork.compute SEAAtkinDegreePreludeWork.budget
attribute [local irreducible] SEAAtkinDegreeOrdersWork.scan SEAAtkinDegreeOrdersWork.outerBudget SEAAtkinDegreeOrdersWork.extraBudget

theorem orders_length (ell : Nat) : (orders ell).length=ell := by simp only [orders,List.length_map,List.length_range]

theorem orders_domain (ell order : Nat) (member : order∈orders ell) : 2≤order ∧ order≤ell+1 := by
  obtain ⟨index,within,same⟩ := List.mem_map.mp member
  have inside := List.mem_range.mp within
  omega

theorem scanned_closed (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) :
    let prelude := SEAAtkinDegreePreludeWork.compute host p ell input level shape
    let result := SEAAtkinDegreeOrdersWork.scan host p ell input level shape (orders ell) prelude.state
    BoundedRuntime p (ell+1) result.state ∧ result.state.powers.length≤SEAAtkinDegreeCacheWork.cap ell ∧
      result.extensions≤SEAAtkinDegreeCacheWork.cap ell-1 ∧
        result.cost≤(SEAAtkinDegreeCacheWork.cap ell-1)*SEAAtkinDegreeCacheWork.growthBudget host p ell+
          ell*SEAAtkinDegreeOrdersWork.outerBudget host p ell+SEAAtkinDegreeOrdersWork.extraBudget host p ell+
            SEAAtkinDegreeOrdersWork.terminalBudget ell := by
  let prelude := SEAAtkinDegreePreludeWork.compute host p ell input level shape
  let result := SEAAtkinDegreeOrdersWork.scan host p ell input level shape (orders ell) prelude.state
  have closed := SEAAtkinDegreeOrdersBounds.closed host p ell input level shape (orders ell) prelude.state
    (fun order member => (orders_domain ell order member).2) (SEAAtkinDegreePreludeWork.seed_bounded host p ell input level shape)
    (by rw [SEAAtkinDegreePreludeWork.seed_length]; exact SEAAtkinDegreeCacheWork.cap_positive ell)
  have balance := SEAAtkinDegreeOrdersWork.extensions_balance host p ell input level shape (orders ell) prelude.state
  rw [SEAAtkinDegreePreludeWork.seed_length] at balance
  have extensions : result.extensions≤SEAAtkinDegreeCacheWork.cap ell-1 := by
    have length : result.state.powers.length≤SEAAtkinDegreeCacheWork.cap ell := closed.2.1
    change result.state.powers.length=1+result.extensions at balance
    omega
  have scaled := Nat.mul_le_mul_right (SEAAtkinDegreeCacheWork.growthBudget host p ell) extensions
  have price : result.cost≤result.extensions*SEAAtkinDegreeCacheWork.growthBudget host p ell+
    ell*SEAAtkinDegreeOrdersWork.outerBudget host p ell+SEAAtkinDegreeOrdersWork.extraBudget host p ell+
      SEAAtkinDegreeOrdersWork.terminalBudget ell := by simpa only [orders_length] using closed.2.2
  refine ⟨closed.1,closed.2.1,extensions,?_⟩
  change result.cost≤(SEAAtkinDegreeCacheWork.cap ell-1)*SEAAtkinDegreeCacheWork.growthBudget host p ell+
    ell*SEAAtkinDegreeOrdersWork.outerBudget host p ell+SEAAtkinDegreeOrdersWork.extraBudget host p ell+
      SEAAtkinDegreeOrdersWork.terminalBudget ell
  omega

theorem complete_cost (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) : (compute host p ell input level).cost≤budget host p ell input.cells.length := by
  have header := SEAAtkinDegreeShapeWork.complete_cost p ell input
  rw [compute]
  split
  · rename_i shape
    have square := SEAAtkinDegreeSquarefreeWork.complete_cost host p ell input shape
    dsimp only
    split
    · have prelude := SEAAtkinDegreePreludeWork.complete_cost host p ell input level shape
      split
      · have scanned := (scanned_closed host p ell input level shape).2.2.2
        change SEAAtkinDegreeShapeWork.cost ell input.cells+(SEAAtkinDegreeSquarefreeWork.compute host p ell input shape).cost+
          (SEAAtkinDegreePreludeWork.compute host p ell input level shape).cost+
            (SEAAtkinDegreeOrdersWork.scan host p ell input level shape (orders ell)
              (SEAAtkinDegreePreludeWork.compute host p ell input level shape).state).cost+6≤_
        unfold budget
        omega
      · change SEAAtkinDegreeShapeWork.cost ell input.cells+(SEAAtkinDegreeSquarefreeWork.compute host p ell input shape).cost+
          (SEAAtkinDegreePreludeWork.compute host p ell input level shape).cost+4≤_
        unfold budget
        omega
    · change SEAAtkinDegreeShapeWork.cost ell input.cells+(SEAAtkinDegreeSquarefreeWork.compute host p ell input shape).cost+3≤_
      unfold budget
      omega
  · change SEAAtkinDegreeShapeWork.cost ell input.cells+2≤_
    unfold budget
    omega

theorem extensions_bound (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) : (compute host p ell input level).extensions≤SEAAtkinDegreeCacheWork.cap ell-1 := by
  rw [compute]
  split
  · rename_i shape
    dsimp only
    split
    · split
      · exact (scanned_closed host p ell input level shape).2.2.1
      · exact Nat.zero_le _
    · exact Nat.zero_le _
  · exact Nat.zero_le _

theorem rounds_bound (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) : (compute host p ell input level).rounds≤ell := by
  rw [compute]
  split
  · rename_i shape
    dsimp only
    split
    · split
      · simpa only [orders_length] using SEAAtkinDegreeOrdersWork.rounds_bound host p ell input level shape (orders ell) _
      · exact Nat.zero_le _
    · exact Nat.zero_le _
  · exact Nat.zero_le _

theorem factorization_bound (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) : (compute host p ell input level).factorizations≤1 := by
  rw [compute]
  split
  · rename_i shape
    dsimp only
    split
    · split
      · exact SEAAtkinDegreeOrdersWork.factorization_bound host p ell input level shape (orders ell) _
      · exact Nat.zero_le _
    · exact Nat.zero_le _
  · exact Nat.zero_le _

theorem order_calls_bound (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) : (compute host p ell input level).orderCalls≤ell := by
  rw [compute]
  split
  · rename_i shape
    dsimp only
    split
    · split
      · exact (SEAAtkinDegreeOrdersWork.order_calls_bound host p ell input level shape (orders ell) _).trans
          (by simpa only [orders_length] using SEAAtkinDegreeOrdersWork.rounds_bound host p ell input level shape (orders ell) _)
      · exact Nat.zero_le _
    · exact Nat.zero_le _
  · exact Nat.zero_le _

theorem proper_checks_bound (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) : (compute host p ell input level).properChecks≤SEAAtkinDegreeCacheWork.cap ell-1 := by
  rw [compute]
  split
  · rename_i shape
    dsimp only
    split
    · split
      · exact SEAAtkinDegreeOrdersWork.proper_checks_bound host p ell input level shape (orders ell) _
          (fun order member => (orders_domain ell order member).2)
      · exact Nat.zero_le _
    · exact Nat.zero_le _
  · exact Nat.zero_le _

theorem total_calls_bound (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) :
    (compute host p ell input level).orderCalls+(compute host p ell input level).properChecks≤ell+SEAAtkinDegreeCacheWork.cap ell-1 := by
  have orders := order_calls_bound host p ell input level
  have proper := proper_checks_bound host p ell input level
  have positive := SEAAtkinDegreeCacheWork.cap_positive ell
  omega

end Cryptopals.SEAAtkinDegreeWork
