import SEAAtkinDegreeOrdersWork
import SEAAtkinDegreeProperMeaning
import SEAAtkinDegreeController

set_option autoImplicit false
set_option Elab.async false

/-! The actual stateful order traversal equals the proved source-array
controller. Every failed order preserves its reached cache, and the
first fixed candidate either passes all proper guards or returns None. -/
namespace Cryptopals.SEAAtkinDegreeOrdersMeaning

open SEAAtkinDegreeInput SEAAtkinFrobeniusSeedWork SEAAtkinDegreeCacheMeaning SEAAtkinDegreePrices
open SEAAtkinSourceCache

attribute [local irreducible] SEAAtkinDegreeCacheWork.call SEAAtkinDegreeProperWork.scan SEAAtkinDivisorPrograms.compute

theorem correct (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (orders : List Nat) (state : Runtime)
    (domain : ∀ order∈orders,2≤order) (valid : Correct p input.cells.dropLast state) :
    Correct p input.cells.dropLast (SEAAtkinDegreeOrdersWork.scan host p ell input level shape orders state).state ∧
      (SEAAtkinDegreeOrdersWork.scan host p ell input level shape orders state).value=
        SEAAtkinDegreeController.scanOrders p ell input.cells (sourcePower p input.cells.dropLast) orders := by
  classical
  induction orders generalizing state with
  | nil => exact ⟨valid,rfl⟩
  | cons order rest ih =>
      let power := SEAAtkinDegreeCacheWork.call host p ell input level shape order state
      have first := call_correct host p ell input level shape order state valid
      have comparison : equalCells power.value x=true ↔ sourcePower p input.cells.dropLast order=[0,1] := by
        rw [equal_cells_iff,first.2]
        rfl
      have lower := domain order List.mem_cons_self
      have restDomain : ∀ n∈rest,2≤n := fun n member => domain n (List.mem_cons_of_mem order member)
      rw [SEAAtkinDegreeOrdersWork.scan]
      split
      · rename_i divisible
        dsimp only
        split
        · rename_i matched
          let factors := SEAAtkinDivisorPrograms.compute host order
          let proper := SEAAtkinDegreeProperWork.scan host p ell input level shape order factors.factors power.state
          have checked := SEAAtkinDegreeProperMeaning.correct host p ell input level shape order factors.factors power.state first.1
          have factorsEqual : factors.factors=SEAAtkinManualDivisors.primeDivisors order :=
            SEAAtkinDivisorMeaning.exhaustive_agreement host order (by omega)
          have guard : proper.passed=true ↔ SEAAtkinDegreeController.properGuard p input.cells
              (sourcePower p input.cells.dropLast) order := by
            rw [checked.2,factorsEqual]
            rfl
          refine ⟨checked.1,?_⟩
          change (if proper.passed then some order else none)=_
          have candidate : (ell+1)%order=0 ∧ sourcePower p input.cells.dropLast order=[0,1] :=
            ⟨divisible,comparison.mp matched⟩
          conv_rhs => rw [SEAAtkinDegreeController.scanOrders,ite_eq_left candidate]
          by_cases accepted : proper.passed=true
          · rw [ite_eq_left accepted,ite_eq_left (guard.mp accepted)]
          · rw [ite_eq_right accepted,ite_eq_right (fun all => accepted (guard.mpr all))]
        · rename_i unmatched
          have future := ih power.state restDomain first.1
          refine ⟨future.1,?_⟩
          change (SEAAtkinDegreeOrdersWork.scan host p ell input level shape rest power.state).value=_
          have rejected : ¬((ell+1)%order=0 ∧ sourcePower p input.cells.dropLast order=[0,1]) :=
            fun candidate => unmatched (comparison.mpr candidate.2)
          conv_rhs => rw [SEAAtkinDegreeController.scanOrders,ite_eq_right rejected]
          exact future.2
      · rename_i nondivisible
        have future := ih state restDomain valid
        refine ⟨future.1,?_⟩
        change (SEAAtkinDegreeOrdersWork.scan host p ell input level shape rest state).value=_
        have rejected : ¬((ell+1)%order=0 ∧ sourcePower p input.cells.dropLast order=[0,1]) :=
          fun candidate => nondivisible candidate.1
        conv_rhs => rw [SEAAtkinDegreeController.scanOrders,ite_eq_right rejected]
        exact future.2

end Cryptopals.SEAAtkinDegreeOrdersMeaning
