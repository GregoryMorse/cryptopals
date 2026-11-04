import SEAElkiesRetainedImageWork

set_option autoImplicit false
set_option Elab.async false

/-! The recursive Elkies visit starts from an already constructed child.
Its real seed/one-image frame and entire scan share the retained runtime.
Bounds cover every outcome, without reconstructing that child or assuming
successful comparisons, an empty input cache, or a supplied local price. -/
namespace Cryptopals.SEAElkiesRetainedScanWork

open SchoofPointRuntime SchoofPreparedStartContracts SchoofReachedWork

abbrev Value := SEAElkiesScanProgram.Value
abbrev Prepared := SchoofPreparedInitializationWork.Prepared

variable {p height width : Nat} [Fact (Nat.Prime p)]

structure Inputs (ctx : Context p height width) where
  wide : 2≤width
  ell : Nat
  level : 3≤ell
  a : Int
  aBound : SchoofSignedProductWork.Bounded height width [a]
  kernelLow : List Int
  kernelLead : Int

def queries (ctx : Context p height width) (input : Inputs ctx) : Nat := SEAElkiesScanControl.queries ((input.ell-1)/2)

noncomputable def execute (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared) : Run Runtime Value (Option Nat) :=
  fun state =>
    let first := SEAElkiesRetainedImageWork.execute ctx prepared state
    let next := SEAElkiesScanSelection.execute ctx input.ell input.kernelLow input.kernelLead [input.a] first.value.2 first.value.1 first.state
    ⟨next.result,next.state,first.cost+next.cost+4⟩

def budget (ctx : Context p height width) (input : Inputs ctx) : Nat :=
  SEAElkiesRetainedImageWork.budget ctx+SEAElkiesScanSelection.budget ctx input.ell input.kernelLow input.kernelLead+4

theorem result_erasure (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) :
    (execute ctx input prepared state).result=SEAElkiesScanSelection.reference ctx input.ell input.kernelLow input.kernelLead [input.a]
      (SEAElkiesRetainedImageWork.execute ctx prepared state).value.2 (SEAElkiesRetainedImageWork.execute ctx prepared state).value.1 := by
  have points := SEAElkiesRetainedImageWork.frame_good ctx input.wide prepared generated state valid
  have nextValid := SEAElkiesRetainedImageWork.runtime_valid ctx input.wide prepared generated state valid
  exact (SEAElkiesScanSelection.complete_checked ctx input.ell input.level input.kernelLow input.kernelLead [input.a] input.aBound _ _
    points.2 points.1 _ nextValid).1

theorem returned_range (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) (value : Nat)
    (returned : (execute ctx input prepared state).result=.ok (some value)) : 0 < value ∧ value < input.ell := by
  have points := SEAElkiesRetainedImageWork.frame_good ctx input.wide prepared generated state valid
  have nextValid := SEAElkiesRetainedImageWork.runtime_valid ctx input.wide prepared generated state valid
  exact SEAElkiesScanSelection.actual_selected_range ctx input.ell input.level input.kernelLow input.kernelLead [input.a] input.aBound
    _ _ points.2 points.1 _ nextValid value returned

theorem complete (ctx : Context p height width) (input : Inputs ctx) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) :
    Valid ctx (execute ctx input prepared state).state ∧
      entries (execute ctx input prepared state).state ≤ entries state+queries ctx input ∧
      (execute ctx input prepared state).cost+statePotential ctx (execute ctx input prepared state).state ≤
        budget ctx input+queries ctx input*queryBudget ctx (entries state+queries ctx input)+statePotential ctx state := by
  let first := SEAElkiesRetainedImageWork.execute ctx prepared state
  let next := SEAElkiesScanSelection.execute ctx input.ell input.kernelLow input.kernelLead [input.a] first.value.2 first.value.1 first.state
  have preparedWork := SEAElkiesRetainedImageWork.bounded_frame ctx input.wide prepared generated state valid
  have points := SEAElkiesRetainedImageWork.frame_good ctx input.wide prepared generated state valid
  have nextValid := SEAElkiesRetainedImageWork.runtime_valid ctx input.wide prepared generated state valid
  have scan := SEAElkiesScanSelection.complete_checked ctx input.ell input.level input.kernelLow input.kernelLead [input.a] input.aBound
    first.value.2 first.value.1 points.2 points.1 first.state nextValid
  refine ⟨scan.2.1,?_,?_⟩
  · have growth := scan.2.2.1
    change entries next.state ≤ entries state+queries ctx input
    change entries next.state ≤ entries first.state+queries ctx input at growth
    have same : entries first.state=entries state := rfl
    rw [same] at growth
    exact growth
  · have earlier : first.cost+statePotential ctx first.state ≤ SEAElkiesRetainedImageWork.budget ctx+statePotential ctx state := preparedWork.2.2.2
    have later := scan.2.2.2.2
    change next.cost+statePotential ctx next.state ≤
      SEAElkiesScanSelection.budget ctx input.ell input.kernelLow input.kernelLead+
        queries ctx input*queryBudget ctx (entries first.state+queries ctx input)+statePotential ctx first.state at later
    have same : entries first.state=entries state := rfl
    rw [same] at later
    change first.cost+next.cost+4+statePotential ctx next.state ≤ _
    unfold budget
    omega

end Cryptopals.SEAElkiesRetainedScanWork
