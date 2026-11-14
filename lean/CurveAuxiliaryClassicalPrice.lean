import CurveAuxiliaryGeneratedBounds
import CurveAuxiliarySelectionPrice
import SchoofOriginalGeneratedEntry

set_option autoImplicit false
set_option Elab.async false

/-! Auxiliary-list substitution in the complete generated classical price.
The remaining residue sum is the actual source-defined R9.2 leaf, not a
caller-supplied fee. The final unused search is paid but not sent to CRT. -/
namespace Cryptopals.CurveAuxiliaryClassicalPrice

open CurveAuxiliaryGeneratedBounds
open SchoofOddSelectorPublic (curveCutoff)
open SchoofCounterSelectedWork

variable {p height : Nat} [Fact (Nat.Prime p)]

def inputWidth (p : Nat) : Nat := (2*curveCutoff p).size

theorem inputs_bounded (config : Configuration p height) (room : Room config) :
    ∀ q ∈ SchoofCounterGeneratedCore.inputs config, q ≤ 2*curveCutoff p := by
  by_cases odd : config.oddOnly = true
  · obtain ⟨values, meaning, equal, _⟩ := SchoofCounterGeneratedOddInputs.completed config room
    simp only [SchoofCounterGeneratedCore.inputs, ite_eq_left odd, equal]
    intro q member
    have bound := meaning.bounded q member
    omega
  · obtain ⟨values, done⟩ := SchoofCounterGeneratedCandidates.completed config room
    intro q member
    change q ∈ (if config.oddOnly then SchoofCounterGeneratedOddInputs.inputs config
      else SchoofCounterGeneratedCandidates.inputs config) at member
    simp only [ite_eq_right odd, SchoofCounterGeneratedCandidates.inputs,
      SchoofClassicalSelectionBridge.inputs] at member
    rcases List.mem_append.mp member with earlier | final
    · have bound := done.meaning.bounded q earlier
      omega
    · have equal := List.mem_singleton.mp final
      simpa only [equal, SchoofCounterGeneratedCandidates.report] using done.meaning.domain.within

theorem selection_bound (config : Configuration p height) (room : Room config) :
    SchoofCounterSelectionWork.budget p (SchoofCounterGeneratedCandidates.bound config) config.oddOnly
      (SchoofCounterGeneratedCore.inputs config) 1 0 ≤
      CurveAuxiliarySelectionPrice.uniformBudget p (SchoofCounterGeneratedCandidates.bound config) config.oddOnly
        (count p) 1 0 (inputWidth p) :=
  CurveAuxiliarySelectionPrice.uniform_bound _ _ _ _ _ _ _ _ (inputs_count config room)
    (fun q member => Nat.size_le_size (inputs_bounded config room q member))

theorem finish_mono (a A stop check : Nat) (within : a ≤ A) :
    SchoofCrtRecoveryWork.finishBudget a stop check ≤ SchoofCrtRecoveryWork.finishBudget A stop check := by
  unfold SchoofCrtRecoveryWork.finishBudget
  dsimp only
  gcongr

variable (config : Configuration p height)
variable [(QuadraticTwistCount.shortCurve (config.curve.a : ZMod p) (config.curve.b : ZMod p)).IsElliptic]

noncomputable def residueSum (room : Room config) : Nat :=
  ((classicalSteps config room).map (fun step => SchoofCounterResidueWork.budget config.curve step+3)).sum

noncomputable def budget (room : Room config) : Nat :=
  SchoofCounterRootPolicyWork.beginBudget (policy config) height+
    CurveAuxiliarySelectionPrice.uniformBudget p (SchoofCounterGeneratedCandidates.bound config) config.oddOnly
      (count p) 1 0 (inputWidth p)+residueSum config room+
    CurveAuxiliaryCrtPrice.uniformBudget (count p) 1 (width p)+
    SchoofCounterRootPolicyWork.finishBudget (policy config) height+
    SchoofCrtRecoveryWork.finishBudget (1+count p*width p) (height+3) (height+3)+
    SchoofCounterBoundaryWork.orderBudget height+SchoofCounterGeneratedCore.extraBudget config+27

attribute [local irreducible] SchoofCounterResidueWork.budget

theorem generated_budget_bound (room : Room config) :
    SchoofCounterGeneratedCore.budget config room ≤ budget config room := by
  have selected := selection_bound config room
  have crt := classical_crt_price config room
  have finished := finish_mono _ _ (height+3) (height+3) (Nat.add_le_add_left (classical_width_sum config room) 1)
  unfold SchoofCounterGeneratedCore.budget SchoofCounterBoundaryWork.budget
    SchoofCounterInterleavedWork.budget budget residueSum
  dsimp only [classicalSteps,SchoofCounterGeneratedCandidates.bound] at selected crt finished ⊢
  omega

theorem complete_cost (room : Room config) :
    (SchoofCounterGeneratedCore.count config room).work+(SchoofCounterGeneratedCore.count config room).retained ≤ budget config room :=
  (SchoofCounterGeneratedCore.complete_cost config room).trans (generated_budget_bound config room)

theorem actual_order_with_budget (room : Room config) :
    (SchoofCounterGeneratedCore.count config room).result = some (Nat.card
      (QuadraticTwistCount.shortCurve (config.curve.a : ZMod p) (config.curve.b : ZMod p)).Point : Int) ∧
    (SchoofCounterGeneratedCore.count config room).work+(SchoofCounterGeneratedCore.count config room).retained ≤ budget config room :=
  ⟨SchoofCounterGeneratedCore.actual_order config room, complete_cost config room⟩

end Cryptopals.CurveAuxiliaryClassicalPrice
