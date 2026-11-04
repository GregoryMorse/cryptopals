import SEAKernelExtractionPrograms
import SEAKernelResidualMeaning
import SEAElkiesKernelSeriesExtraction

set_option autoImplicit false
set_option Elab.async false

/-! The descending scan refines the existing constructive triangular solve.
Both the whole residual and every low-first kernel cell are derived from
actual updates. Power-table and initial-target meanings are input refinements;
the complete constructor derives them from its preceding computed stages. -/
namespace Cryptopals.SEAKernelExtractionMeaning

open SEAKernelExtractionPrograms SEAKernelSeriesPrograms
open SEAElkiesKernelSeriesExtraction SEAEtaJExtraction SEAEtaPowerStreams

def PowersRefine (p degree : Nat) (unit : Nat → ZMod p) (powers : Nat → List Int) : Prop :=
  ∀ index, index ≤ degree → ∀ n, n ≤ degree → (powers index |>.getD n 0 : ZMod p)=powerStream unit index n

def Refines (p degree : Nat) [Fact (Nat.Prime p)] (unit target : Nat → ZMod p) (count : Nat) (state : State) : Prop :=
  (∀ i, i ≤ degree → (state.residual i : ZMod p)=sourceResidual unit target degree count i) ∧
  (∀ i, i ≤ degree → (state.kernel (degree-i) : ZMod p)=extractedPrefix unit target degree count i)

attribute [local irreducible] SEAKernelResidualLoop.run sourceResidual extractedPrefix run

theorem initial_refines (p degree : Nat) [Fact (Nat.Prime p)] (unit target : Nat → ZMod p) (incoming : Cells)
    (meaning : ∀ i, i ≤ degree → (incoming i : ZMod p)=target i) : Refines p degree unit target 0 (initial incoming) := by
  constructor
  · intro i within
    simpa only [initial,sourceResidual] using meaning i within
  · intro i _
    simp only [initial,extractedPrefix,Int.cast_zero]

theorem step_refines (csharp : Bool) (p degree shift : Nat) [Fact (Nat.Prime p)] (within : shift ≤ degree)
    (unit target : Nat → ZMod p) (powers : Nat → List Int) (table : PowersRefine p degree unit powers)
    (before : State) (valid : Refines p degree unit target shift before) :
    Refines p degree unit target (shift+1) (step csharp p degree shift powers before).state := by
  constructor
  · intro i inside
    change ((SEAKernelResidualLoop.run csharp p degree shift (before.residual shift) (powers (degree-shift)) before.residual
      (SEAKernelResidualLoop.width degree shift)).cells i : ZMod p)=_
    rw [SEAKernelResidualMeaning.complete_field csharp p degree shift (Fact.out : Nat.Prime p).pos within _ _ _ i inside,
      sourceResidual,valid.1 i inside,valid.1 shift within,
      table (degree-shift) (by omega) (i-shift) (by omega)]
  · intro i inside
    change (Function.update before.kernel (degree-shift) (before.residual shift) (degree-i) : ZMod p)=_
    by_cases pivot : i=shift
    · subst i
      rw [Function.update_self]
      exact (valid.1 shift within).trans (source_residual_pivot unit target degree shift)
    · have different : degree-i≠degree-shift := by omega
      rw [Function.update_of_ne different,extractedPrefix,Function.update_of_ne pivot]
      exact valid.2 i inside

theorem run_refines (csharp : Bool) (p degree count : Nat) [Fact (Nat.Prime p)] (within : count ≤ degree+1)
    (unit target : Nat → ZMod p) (powers : Nat → List Int) (table : PowersRefine p degree unit powers)
    (incoming : Cells) (meaning : ∀ i, i ≤ degree → (incoming i : ZMod p)=target i) :
    Refines p degree unit target count (run csharp p degree powers incoming count).state := by
  induction count with
  | zero => rw [run]; exact initial_refines p degree unit target incoming meaning
  | succ count ih =>
    rw [run]
    exact step_refines csharp p degree count (by omega) unit target powers table _ (ih (by omega))

theorem complete_kernel_coefficient (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (unit target : Nat → ZMod p) (powers : Nat → List Int) (table : PowersRefine p degree unit powers)
    (incoming : Cells) (meaning : ∀ i, i ≤ degree → (incoming i : ZMod p)=target i) (k : Nat) (within : k ≤ degree) :
    ((run csharp p degree powers incoming (degree+1)).state.kernel k : ZMod p)=
      extractedPrefix unit target degree (degree+1) (degree-k) := by
  have full := (run_refines csharp p degree (degree+1) (Nat.le_refl _) unit target powers table incoming meaning).2
    (degree-k) (by omega)
  have address : degree-(degree-k)=k := by omega
  simpa only [address] using full

theorem complete_series_kernel (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (coefficients logarithm : Nat → ZMod p) (powers : Nat → List Int)
    (table : PowersRefine p degree (wpUnit coefficients) powers) (incoming : Cells)
    (meaning : ∀ i, i ≤ degree → (incoming i : ZMod p)=expStream logarithm i) (k : Nat) (within : k ≤ degree) :
    ((run csharp p degree powers incoming (degree+1)).state.kernel k : ZMod p)=kernelCoefficient coefficients logarithm degree k := by
  simpa only [kernelCoefficient,extracted,ite_eq_left within] using
    complete_kernel_coefficient csharp p degree (wpUnit coefficients) (expStream logarithm) powers table incoming meaning k within

theorem complete_residual_field_zero (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (unit target : Nat → ZMod p) (constant : unit 0=1) (powers : Nat → List Int) (table : PowersRefine p degree unit powers)
    (incoming : Cells) (meaning : ∀ i, i ≤ degree → (incoming i : ZMod p)=target i) (i : Nat) (within : i ≤ degree) :
    ((run csharp p degree powers incoming (degree+1)).state.residual i : ZMod p)=0 := by
  rw [(run_refines csharp p degree (degree+1) (Nat.le_refl _) unit target powers table incoming meaning).1 i within]
  exact source_residual_visited_zero unit target degree (degree+1) constant i (by omega)

theorem complete_series_monic (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (coefficients logarithm : Nat → ZMod p) (powers : Nat → List Int)
    (table : PowersRefine p degree (wpUnit coefficients) powers) (incoming : Cells)
    (meaning : ∀ i, i ≤ degree → (incoming i : ZMod p)=expStream logarithm i) :
    ((run csharp p degree powers incoming (degree+1)).state.kernel degree : ZMod p)=1 := by
  rw [complete_series_kernel csharp p degree coefficients logarithm powers table incoming meaning degree (Nat.le_refl _)]
  exact kernel_leading_coefficient_one coefficients logarithm degree

end Cryptopals.SEAKernelExtractionMeaning
