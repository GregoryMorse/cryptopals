import SEAKernelGcdRawFinish

set_option autoImplicit false
set_option Elab.async false

/-! Complete monic gcd computation for an original raw monic kernel and
a computed canonical right array. Nonempty right inputs use the actual
division loop; an empty right scales the raw original kernel. Both routes
are bounded from original lengths, modulus and raw coefficient heights. -/
namespace Cryptopals.SEAKernelGcdWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofPolynomialEuclidExecution
open SEAKernelGcdRawFinish

abbrev Report := SEAKernelGcdRawFinish.Report

noncomputable def compute (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low right : List Int)
    (canonical : normalizeFieldArray p right=right) : Report :=
  if empty : right=[] then
    let finished := SEAKernelGcdRawFinish.compute skip p low
    ⟨finished.values,finished.work+3⟩
  else
    let core := run skip p (kernel low) right [] [1] canonical
    let finished := SchoofPolynomialGcdWork.normalize skip p core.finalR
      (SEAKernelGcdLoopWork.final_canonical_nonempty skip p (kernel low) right [] [1] canonical empty)
    ⟨finished.1,core.gcdCost+finished.2+2⟩

def width (length rightLength : Nat) : Nat := max length rightLength+1

def inputBits (p coefficientBits : Nat) : Nat := p.size+coefficientBits+1

def canonicalFinishBudget (p length rightLength : Nat) : Nat :=
  EuclidInverseWork.inverseBudget p.size+SchoofPolynomialArithmeticWork.multiplicationBudget p.size (width length rightLength)+5

def budget (p coefficientBits length rightLength : Nat) : Nat :=
  SEAKernelGcdLoopWork.budget p.size (inputBits p coefficientBits) (width length rightLength) rightLength+
    SEAKernelGcdRawFinish.budget p coefficientBits length+canonicalFinishBudget p length rightLength+3

theorem result_exact (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low right : List Int)
    (canonical : normalizeFieldArray p right=right) :
    (compute skip p low right canonical).values=sourceMonicGcd p (kernel low) right := by
  unfold compute
  split_ifs with empty
  · rw [SEAKernelGcdRawFinish.result_exact,empty,source_empty_exact]
  · have core := SEAKernelGcdLoopWork.core_exact_nonempty skip p (kernel low) right [] [1] canonical empty
    rw [source_monic_eq_normalize skip]
    simp only [core]

theorem result_canonical (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low right : List Int)
    (canonical : normalizeFieldArray p right=right) :
    normalizeFieldArray p (compute skip p low right canonical).values=(compute skip p low right canonical).values := by
  rw [result_exact]
  exact sourceMonicGcd_canonical p (kernel low) right

theorem normalized_width (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (values : List Int)
    (canonical : normalizeFieldArray p values=values) :
    (SchoofPolynomialGcdWork.normalize skip p values canonical).1.length ≤ values.length := by
  unfold SchoofPolynomialGcdWork.normalize
  dsimp only
  split
  · exact Nat.zero_le _
  · exact SchoofPolynomialInverseWork.scalar_product_length p values _

theorem result_width (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low right : List Int)
    (canonical : normalizeFieldArray p right=right) :
    (compute skip p low right canonical).values.length ≤ max (kernel low).length right.length := by
  unfold compute
  split_ifs with empty
  · rw [SEAKernelGcdRawFinish.result_exact,canonical_length]
    simpa only [kernel,List.length_append,List.length_singleton] using Nat.le_max_left (kernel low).length right.length
  · have finish := normalized_width skip p (run skip p (kernel low) right [] [1] canonical).finalR
      (SEAKernelGcdLoopWork.final_canonical_nonempty skip p (kernel low) right [] [1] canonical empty)
    have core := SEAKernelGcdLoopWork.final_width skip p (max (kernel low).length right.length)
      (kernel low) right [] [1] canonical (Nat.le_max_left _ _) (Nat.le_max_right _ _)
    exact finish.trans core

theorem result_bits (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low right : List Int)
    (canonical : normalizeFieldArray p right=right) :
    SEASeriesReductionWork.Bounded (compute skip p low right canonical).values p.size := by
  intro value member
  exact SchoofCrtStepWork.canonical_bits value p p.size
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _
      (result_canonical skip p low right canonical) value member) (Nat.le_refl _)

theorem complete_cost (skip : Bool) (p coefficientBits : Nat) [Fact (Nat.Prime p)] (low right : List Int)
    (canonical : normalizeFieldArray p right=right) (bounded : SEASeriesReductionWork.Bounded (kernel low) coefficientBits) :
    (compute skip p low right canonical).work ≤ budget p coefficientBits (kernel low).length right.length := by
  unfold compute
  split_ifs with empty
  · have raw := SEAKernelGcdRawFinish.complete_cost skip p coefficientBits low bounded
    change (SEAKernelGcdRawFinish.compute skip p low).work+3 ≤ _
    unfold budget
    omega
  · have within : p<2^p.size := Nat.size_le.mp (Nat.le_refl p.size)
    have leftLength : (kernel low).length ≤ width (kernel low).length right.length :=
      (Nat.le_max_left (kernel low).length right.length).trans (by unfold width; omega)
    have rightLength : right.length ≤ width (kernel low).length right.length :=
      (Nat.le_max_right (kernel low).length right.length).trans (by unfold width; omega)
    have core := SEAKernelGcdLoopWork.complete_core_cost skip p p.size (inputBits p coefficientBits)
      (width (kernel low).length right.length) within (by unfold inputBits; omega)
      (kernel low) right [] [1] canonical leftLength rightLength
      (fun value member => (bounded value member).trans (by unfold inputBits; omega))
    have size := SEAKernelGcdLoopWork.final_width skip p (width (kernel low).length right.length)
      (kernel low) right [] [1] canonical leftLength rightLength
    have finish := SchoofPolynomialGcdWork.normalization_cost_bound skip p p.size (width (kernel low).length right.length)
      within (by unfold width; omega) _ (SEAKernelGcdLoopWork.final_canonical_nonempty skip p (kernel low) right [] [1] canonical empty) size
    change (run skip p (kernel low) right [] [1] canonical).gcdCost+
      (SchoofPolynomialGcdWork.normalize skip p (run skip p (kernel low) right [] [1] canonical).finalR _).2+2 ≤ _
    unfold budget canonicalFinishBudget
    omega

theorem host_value_agreement (p : Nat) [Fact (Nat.Prime p)] (low right : List Int)
    (canonical : normalizeFieldArray p right=right) :
    (compute false p low right canonical).values=(compute true p low right canonical).values := by
  rw [result_exact,result_exact]

end Cryptopals.SEAKernelGcdWork
