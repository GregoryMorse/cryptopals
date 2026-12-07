import Fault66DirectConsumedPath

set_option autoImplicit false
set_option Elab.async false
set_option linter.constructorNameAsVariable false

/-! Construct the finite indexed trace from actual scalar choices and one
fixed six-bit output function. This proves source-to-index realization by
construction; it does not assert a distribution for the output function. -/
namespace Cryptopals.Fault66DirectConstructedTrace

open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectRecordedPath
open Cryptopals.Fault66DirectConsumedPath
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IndexedSourceHazard
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66CurveInputInjective

private abbrev order : Nat := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point

noncomputable def hostIndex (frame : SourceFrame)
    (key : Fin (order - 1))
    (outputs : Point × Point → Sample) : Fin (sourceChoices frame) :=
  (Fintype.equivFin
    (FullChoice frame.known (fullBits frame) frame.targeted))
      (⟨key, fun input => outputs input.val⟩ :
        FullChoice frame.known (fullBits frame) frame.targeted)

def hostPoint (keys : List Nat → Fin (order - 1))
    (history : List Nat) (_index : Nat) : Point :=
  scalarPoint (keys history)

def faultOf (outputs : Point × Point → Sample)
    (left right : Point) : Bool :=
  decide (outputs (left, right) = 0)

noncomputable def hostTrace (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (outputs : Point × Point → Sample) :
    Nat → List Nat → List Nat
  | 0, _ => []
  | remaining + 1, history =>
      let index := hostIndex (frames history) (keys history) outputs
      index.val :: hostTrace frames keys outputs remaining
        (history ++ [index.val])

theorem host_index_realized (frame : SourceFrame)
    (key : Fin (order - 1))
    (outputs : Point × Point → Sample) :
    ChoiceRealization frame (hostIndex frame key outputs)
      (scalarPoint key) (faultOf outputs) := by
  refine ⟨key, outputs, rfl, rfl, ?_⟩
  intro pair
  rfl

theorem host_trace_realized
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (outputs : Point × Point → Sample)
    (remaining : Nat) (history : List Nat) :
    RecordedRealization frames (hostPoint keys) (faultOf outputs)
      remaining history (hostTrace frames keys outputs remaining history) := by
  induction remaining generalizing history with
  | zero => rfl
  | succ previous ih =>
      let index := hostIndex (frames history) (keys history) outputs
      change (∃ inRange : index.val < choices frames history,
        ChoiceRealization (frames history) ⟨index.val, inRange⟩
          (hostPoint keys history index.val) (faultOf outputs) ∧
        RecordedRealization frames (hostPoint keys) (faultOf outputs)
          previous (history ++ [index.val])
            (hostTrace frames keys outputs previous
              (history ++ [index.val])))
      refine ⟨index.isLt, ?_, ih (history ++ [index.val])⟩
      simpa only [index, hostPoint] using
        host_index_realized (frames history) (keys history) outputs

end Cryptopals.Fault66DirectConstructedTrace
