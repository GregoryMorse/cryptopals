import Fault66CausalPointController
import Fault66FirstMissingActual
import Fault66NativeCandidatePoint
import Fault66DirectSampledTrace

set_option autoImplicit false
set_option Elab.async false

/-! Feed the concrete causal stage/trial controller with the same sampled
    scalar point that the actual indexed table model supplies. The remaining
    converse proof must identify its value-based visits with actualNativeVisits. -/
namespace Cryptopals.Fault66CausalTableController

open Cryptopals.Fault66CausalPointController
open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.Fault66NativeCandidatePoint

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

noncomputable def sampledPoint (table : RawTable) : Point :=
  scalarPoint (sampledKey table)

noncomputable def tableStateAfter (world : World) (full : List Bool)
    (history : List RawTable) : State :=
  stateAfter (actualTarget world full) (actualObserve world full)
    (history.map sampledPoint)

noncomputable def nextTableSlot (world : World) (full : List Bool)
    (history : List RawTable) : Option Nat :=
  nextSlot (actualTarget world full) (actualObserve world full)
    (history.map sampledPoint)

theorem sampled_point_eq_native_candidate (table : RawTable) :
    sampledPoint table =
      Cryptopals.Fault66NativeScalarLoop.binaryScale
        Cryptopals.ConcreteCurve.challenge60BasePoint
        ((sampledKey table).val + 1) := by
  exact (native_candidate_eq_scalar_point (sampledKey table)).symm

theorem table_state_after_append (world : World) (full : List Bool)
    (history : List RawTable) (table : RawTable) :
    tableStateAfter world full (history ++ [table]) =
      advance (actualTarget world full) (actualObserve world full)
        (tableStateAfter world full history) (sampledPoint table) := by
  simp only [tableStateAfter, List.map_append, List.map_cons,
    List.map_nil, state_after_append]

theorem next_table_slot_is_reserved (world : World) (full : List Bool)
    (history : List RawTable) (index : Nat)
    (chosen : nextTableSlot world full history = some index) :
    index < Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials := by
  exact next_slot_is_reserved (actualTarget world full)
    (actualObserve world full) (history.map sampledPoint) index chosen

end Cryptopals.Fault66CausalTableController
