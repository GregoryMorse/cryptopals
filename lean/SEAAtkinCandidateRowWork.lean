import SEAAtkinCandidateLegendreMeaning
import SEAAtkinCandidateProperWork

set_option autoImplicit false
set_option Elab.async false

/-! One actually reached trace. The raw discriminant and Euler helper run
first. Companion construction and the whole power run only for a
nonsquare; the proper-divisor traversal runs only after that power passes.
The original-input bound includes all three rejection paths. -/
namespace Cryptopals.SEAAtkinCandidateRowWork

open SchoofCrtStepWork SEAAtkinMatrixWork

structure Report where
  passed : Bool
  work : Nat
  matrixCalls : Nat
  properChecks : Nat

def compute (host : Bool) (ell : Nat) (determinant : Int) (order trace : Nat)
    (divisors : List Nat) : Report :=
  let raw := SEAAtkinCandidateDiscriminantWork.value (trace : Int) determinant
  let symbol := SEAAtkinCandidateLegendreWork.compute host ell raw
  let before := SEAAtkinCandidateDiscriminantWork.cost (trace : Int) determinant+symbol.cost+3
  if symbol.nonsquare then
    let base := SEAAtkinMatrixGuardWork.companion host ell (trace : Int) determinant
    let whole := SEAAtkinScalarPowerWork.compute host ell base order
    let ready := before+SEAAtkinMatrixGuardWork.companionCost host ell (trace : Int) determinant+whole.work+4
    if whole.value then
      let proper := SEAAtkinCandidateProperWork.scan host ell base order divisors
      ⟨proper.passed,ready+proper.work+3,1+proper.checks,proper.checks⟩
    else ⟨false,ready+2,1,0⟩
  else ⟨false,before+2,0,0⟩

def budget (ell order : Nat) : Nat := SEAAtkinCandidateDiscriminantWork.budget ell.size+
  SEAAtkinCandidateLegendreWork.budget ell (SEAAtkinCandidateDiscriminantWork.height ell.size)+
  SEAAtkinMatrixGuardWork.companionBudget ell ell.size ell.size+
  SEAAtkinScalarPowerWork.budget ell ell.size order.size+
  order.size*SEAAtkinCandidateProperWork.unitBudget ell order+16

attribute [local irreducible] SEAAtkinCandidateLegendreWork.compute
  SEAAtkinScalarPowerWork.compute SEAAtkinScalarPowerWork.budget SEAAtkinCandidateProperWork.scan

theorem passed_iff (host : Bool) (ell : Nat) (determinant : Int) (order trace : Nat)
    (divisors : List Nat) :
    (compute host ell determinant order trace divisors).passed=true ↔
      (SEAAtkinCandidateLegendreWork.compute host ell
        (SEAAtkinCandidateDiscriminantWork.value (trace : Int) determinant)).nonsquare=true ∧
      (SEAAtkinScalarPowerWork.compute host ell
        (SEAAtkinMatrixGuardWork.companion host ell (trace : Int) determinant) order).value=true ∧
      ∀ q∈divisors,(SEAAtkinScalarPowerWork.compute host ell
        (SEAAtkinMatrixGuardWork.companion host ell (trace : Int) determinant) (order/q)).value≠true := by
  unfold compute
  dsimp only
  split
  · rename_i nonsquare
    split
    · rename_i whole
      simp only [nonsquare,whole,true_and]
      exact SEAAtkinCandidateProperWork.passed_iff host ell _ order divisors
    · rename_i rejected
      simp only [Bool.false_eq_true,false_iff]
      exact fun valid => rejected valid.2.1
  · rename_i rejected
    simp only [Bool.false_eq_true,false_iff]
    exact fun valid => rejected valid.1

theorem call_bounds (host : Bool) (ell : Nat) (determinant : Int) (order trace : Nat)
    (divisors : List Nat) :
    (compute host ell determinant order trace divisors).properChecks≤divisors.length ∧
    (compute host ell determinant order trace divisors).matrixCalls≤1+divisors.length := by
  have proper := SEAAtkinCandidateProperWork.checks_bound host ell
    (SEAAtkinMatrixGuardWork.companion host ell (trace : Int) determinant) order divisors
  unfold compute
  dsimp only
  split
  · split
    · dsimp only; omega
    · dsimp only; omega
  · dsimp only; omega

theorem complete_cost (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell)
    (determinant : Int) (canonical : 0≤determinant ∧ determinant<ell) (order trace : Nat)
    (within : trace<ell) (divisors : List Nat) (factors : ∀ q∈divisors,q≤order)
    (count : divisors.length≤order.size) :
    (compute host ell determinant order trace divisors).work≤budget ell order := by
  have inputs := SEAAtkinCandidateDiscriminantWork.canonical_input_bits ell trace determinant within canonical
  let raw := SEAAtkinCandidateDiscriminantWork.value (trace : Int) determinant
  let symbol := SEAAtkinCandidateLegendreWork.compute host ell raw
  let base := SEAAtkinMatrixGuardWork.companion host ell (trace : Int) determinant
  let whole := SEAAtkinScalarPowerWork.compute host ell base order
  let proper := SEAAtkinCandidateProperWork.scan host ell base order divisors
  have discriminant := SEAAtkinCandidateDiscriminantWork.complete_cost ell.size (trace : Int) determinant inputs.1 inputs.2
  have rawBits := SEAAtkinCandidateDiscriminantWork.raw_bits ell.size (trace : Int) determinant inputs.1 inputs.2
  have euler : symbol.cost≤SEAAtkinCandidateLegendreWork.budget ell (SEAAtkinCandidateDiscriminantWork.height ell.size) :=
    SEAAtkinCandidateLegendreWork.complete_cost host ell _ raw rawBits
  have companion := SEAAtkinMatrixGuardWork.companion_complete_cost host ell ell.size ell.size (by omega)
    (trace : Int) determinant inputs.1 inputs.2
  have bounded : Bounded ell.size base := canonical_bits ell base
    (SEAAtkinMatrixGuardWork.companion_canonical host ell (by omega) (trace : Int) determinant (by omega))
  have power : whole.work≤SEAAtkinScalarPowerWork.budget ell ell.size order.size :=
    SEAAtkinScalarPowerWork.complete_cost host ell ell.size order.size order (by omega) base bounded (Nat.le_refl _)
  have checks : proper.work≤divisors.length*SEAAtkinCandidateProperWork.unitBudget ell order+1 :=
    SEAAtkinCandidateProperWork.original_count_cost host ell (by omega) base bounded order divisors factors count
  have allChecks := Nat.mul_le_mul_right (SEAAtkinCandidateProperWork.unitBudget ell order) count
  unfold compute
  change (if symbol.nonsquare then
    if whole.value then
      ⟨proper.passed,SEAAtkinCandidateDiscriminantWork.cost (trace : Int) determinant+symbol.cost+3+
        SEAAtkinMatrixGuardWork.companionCost host ell (trace : Int) determinant+whole.work+4+proper.work+3,
        1+proper.checks,proper.checks⟩
    else ⟨false,SEAAtkinCandidateDiscriminantWork.cost (trace : Int) determinant+symbol.cost+3+
      SEAAtkinMatrixGuardWork.companionCost host ell (trace : Int) determinant+whole.work+4+2,1,0⟩
    else ⟨false,SEAAtkinCandidateDiscriminantWork.cost (trace : Int) determinant+symbol.cost+3+2,0,0⟩ : Report).work≤_
  unfold budget
  split_ifs <;> dsimp only <;> omega

end Cryptopals.SEAAtkinCandidateRowWork
