import SEABezoutRawInverseExecution
import SEABezoutExternalWork

set_option autoImplicit false
set_option Elab.async false

/-! A complete single external Bézout call. First compute the generated
inverse; only a returned inverse reaches the separately executed
schoolbook certificate. No successful inverse or intermediate sizes are
caller premises of the work bound. -/
namespace Cryptopals.SEABezoutAttemptWork

open Polynomial SchoofIntBridge SchoofTorsionRing
open SchoofPolynomialEuclidWork SEAKernelGcdRawFinish

variable (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low value : List Int)
    (canonical : normalizeFieldArray p value=value) (positive : 0<low.length)

noncomputable def compute : SEABezoutExternalWork.Report :=
  let inverseCost := SEABezoutRawInverseExecution.cost skip p low value canonical positive
  match SEABezoutRawInverseExecution.result skip p low value canonical positive with
  | none => ⟨false,inverseCost+1⟩
  | some inverse =>
      let report := SEABezoutExternalWork.verify skip p low value inverse
      ⟨report.accepted,inverseCost+report.cost+2⟩

def budget (p coefficientBits : Nat) (low value : List Int) : Nat :=
  SEABezoutRawInverseExecution.budget p coefficientBits low value+
    SEABezoutExternalWork.budget p coefficientBits (initialLimit (kernel low) value)+2

theorem complete_cost (coefficientBits : Nat) (bounded : SEASeriesReductionWork.Bounded (kernel low) coefficientBits) :
    (compute skip p low value canonical positive).cost ≤ budget p coefficientBits low value := by
  have inverseCost := SEABezoutRawInverseExecution.complete_cost skip p low value canonical positive coefficientBits bounded
  unfold compute
  cases found : SEABezoutRawInverseExecution.result skip p low value canonical positive with
  | none =>
      dsimp only
      unfold budget
      omega
  | some inverse =>
      have shape := SEABezoutRawInverseExecution.returned_shape skip p low value canonical positive inverse found
      have externalCost := SEABezoutExternalWork.complete_cost skip p coefficientBits (initialLimit (kernel low) value)
        low value inverse (by unfold initialLimit; omega) (by unfold initialLimit; omega)
        (by unfold initialLimit kernel; simp only [List.length_append,List.length_singleton]; omega)
        bounded canonical shape.1
      dsimp only
      unfold budget
      omega

theorem accepted_iff_unit :
    (compute skip p low value canonical positive).accepted=true ↔ sourceMonicGcd p value (kernel low)=[1] := by
  have inverseLaw := SEABezoutRawInverseExecution.result_isSome_iff_unit skip p low value canonical positive
  cases found : SEABezoutRawInverseExecution.result skip p low value canonical positive with
  | none =>
      have notUnit : sourceMonicGcd p value (kernel low)≠[1] := by
        intro unit
        have alive := inverseLaw.mpr unit
        rw [found] at alive
        exact Bool.noConfusion alive
      simp [compute,found,notUnit]
  | some inverse =>
      have certificate := SEABezoutRawInverseExecution.returned_certificate skip p low value canonical positive inverse found
      have checked := SEABezoutExternalWork.accepts_certificate skip p low value inverse positive certificate
      have unit : sourceMonicGcd p value (kernel low)=[1] := inverseLaw.mp (by rw [found]; rfl)
      simp [compute,found,checked,unit]

theorem inverse_failure_prefix
    (failed : SEABezoutRawInverseExecution.result skip p low value canonical positive=none) :
    (compute skip p low value canonical positive).accepted=false ∧
      (compute skip p low value canonical positive).cost=
        SEABezoutRawInverseExecution.cost skip p low value canonical positive+1 := by
  simp [compute,failed]

theorem reached_external_certificate (unit : sourceMonicGcd p value (kernel low)=[1]) :
    ∃ inverse, SEABezoutRawInverseExecution.result skip p low value canonical positive=some inverse ∧
      (SEABezoutExternalWork.verify skip p low value inverse).accepted=true ∧
      (compute skip p low value canonical positive).cost=
        SEABezoutRawInverseExecution.cost skip p low value canonical positive+
          (SEABezoutExternalWork.verify skip p low value inverse).cost+2 := by
  have alive := (SEABezoutRawInverseExecution.result_isSome_iff_unit skip p low value canonical positive).mpr unit
  cases found : SEABezoutRawInverseExecution.result skip p low value canonical positive with
  | none => rw [found] at alive; exact Bool.noConfusion alive
  | some inverse =>
      refine ⟨inverse,rfl,?_,?_⟩
      · exact SEABezoutExternalWork.accepts_certificate skip p low value inverse positive
          (SEABezoutRawInverseExecution.returned_certificate skip p low value canonical positive inverse found)
      · simp only [compute,found]

end Cryptopals.SEABezoutAttemptWork
