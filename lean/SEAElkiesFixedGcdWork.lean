import SEAElkiesFixedDifferenceWork
import SEAKernelGcdLoopWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete plain source gcd, with original-width Euclid work and the
actual final monic normalization. Both canonical inputs are derived in
the fixed-root composition. The empty right input still executes the
final scalar inverse and convolution on its nonempty left input. -/
namespace Cryptopals.SEAElkiesFixedGcdWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofPolynomialArrayBounds
open SchoofPolynomialEuclidExecution

structure Report where
  value : List Int
  work : Nat

noncomputable def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int)
    (leftCanonical : normalizeFieldArray p left=left) (rightCanonical : normalizeFieldArray p right=right) : Report :=
  ⟨SchoofPolynomialGcdWork.result (!csharp) p left right leftCanonical rightCanonical,
    SchoofPolynomialGcdWork.cost (!csharp) p left right leftCanonical rightCanonical⟩

def budget (p width : Nat) : Nat := width*(SEAKernelGcdLoopWork.divisionBudget p.size p.size width+2)+
  EuclidInverseWork.inverseBudget p.size+SchoofPolynomialArithmeticWork.multiplicationBudget p.size width+8

theorem complete_cost (csharp : Bool) (p width : Nat) [Fact (Nat.Prime p)] (positiveWidth : 0 < width)
    (left right : List Int) (leftCanonical : normalizeFieldArray p left=left) (rightCanonical : normalizeFieldArray p right=right)
    (leftLength : left.length ≤ width) (rightLength : right.length ≤ width) :
    (compute csharp p left right leftCanonical rightCanonical).work ≤ budget p width := by
  have bounded := SEAKernelGcdLoopWork.canonical_input_bits p p.size p.size (Fact.out : Nat.Prime p).pos
    (Nat.lt_size_self p) (Nat.le_refl _) left leftCanonical
  have coreCost := SEAKernelGcdLoopWork.complete_core_cost (!csharp) p p.size p.size width (Nat.lt_size_self p)
    (Nat.le_refl _) left right [] [1] rightCanonical leftLength rightLength bounded
  have coreWidth := SEAKernelGcdLoopWork.final_width (!csharp) p width left right [] [1] rightCanonical leftLength rightLength
  have coreCanonical := final_canonical (!csharp) p left right [] [1] rightCanonical leftCanonical
  have normalization := SchoofPolynomialGcdWork.normalization_cost_bound (!csharp) p p.size width (Nat.lt_size_self p)
    positiveWidth _ coreCanonical coreWidth
  have scaled := Nat.mul_le_mul_right (SEAKernelGcdLoopWork.divisionBudget p.size p.size width+2) rightLength
  unfold SEAKernelGcdLoopWork.budget at coreCost
  unfold compute SchoofPolynomialGcdWork.cost budget
  dsimp only
  omega

theorem value_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int)
    (leftCanonical : normalizeFieldArray p left=left) (rightCanonical : normalizeFieldArray p right=right) :
    (compute csharp p left right leftCanonical rightCanonical).value=sourceMonicGcd p left right :=
  SchoofPolynomialGcdWork.result_exact (!csharp) p left right leftCanonical rightCanonical

theorem output_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int)
    (leftCanonical : normalizeFieldArray p left=left) (rightCanonical : normalizeFieldArray p right=right) :
    normalizeFieldArray p (compute csharp p left right leftCanonical rightCanonical).value=
      (compute csharp p left right leftCanonical rightCanonical).value := by
  rw [value_exact]
  exact sourceMonicGcd_canonical p left right

theorem output_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right : List Int)
    (leftCanonical : normalizeFieldArray p left=left) (rightCanonical : normalizeFieldArray p right=right) :
    Canonical p (compute csharp p left right leftCanonical rightCanonical).value :=
  canonical_cells p (Fact.out : Nat.Prime p).pos _ (output_normalized csharp p left right leftCanonical rightCanonical)

theorem normalization_length (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (values : List Int)
    (canonical : normalizeFieldArray p values=values) :
    (SchoofPolynomialGcdWork.normalize skip p values canonical).1.length ≤ values.length := by
  unfold SchoofPolynomialGcdWork.normalize
  dsimp only
  split
  · simp_all
  · rename_i nonempty
    let lead := values.getLast nonempty
    have nonzero : (lead : ZMod p)≠0 := by
      have actual := normalizeFieldArray_lead_nonzero p values (by rw [canonical]; exact nonempty)
      simpa only [canonical] using actual
    let witness := manualInverseInt_correct p lead nonzero
    have product := product_length p values [witness.choose]
    have live : ¬(values=[] ∨ [witness.choose]=[]) := by simp only [List.cons_ne_nil,or_false]; exact nonempty
    rw [ite_eq_right live] at product
    simpa only [List.length_singleton,Nat.add_sub_cancel] using product

theorem output_length (csharp : Bool) (p width : Nat) [Fact (Nat.Prime p)] (left right : List Int)
    (leftCanonical : normalizeFieldArray p left=left) (rightCanonical : normalizeFieldArray p right=right)
    (leftLength : left.length ≤ width) (rightLength : right.length ≤ width) :
    (compute csharp p left right leftCanonical rightCanonical).value.length ≤ width := by
  have coreWidth := SEAKernelGcdLoopWork.final_width (!csharp) p width left right [] [1] rightCanonical leftLength rightLength
  have coreCanonical := final_canonical (!csharp) p left right [] [1] rightCanonical leftCanonical
  exact (normalization_length (!csharp) p _ coreCanonical).trans coreWidth

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (left right : List Int)
    (leftCanonical : normalizeFieldArray p left=left) (rightCanonical : normalizeFieldArray p right=right) :
    (compute false p left right leftCanonical rightCanonical).value=(compute true p left right leftCanonical rightCanonical).value := by
  rw [value_exact,value_exact]

end Cryptopals.SEAElkiesFixedGcdWork
