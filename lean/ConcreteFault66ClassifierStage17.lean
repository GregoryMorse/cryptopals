import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage17

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage17
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage17_classified :
    classify fault stage17_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] = 216726 := by decide
  have hstate : afterPrefix stage17_point stage17_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] =
      stage17_accumulator := by
    calc
      afterPrefix stage17_point stage17_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] • stage17_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage17_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false]
      _ = 216726 • stage17_point := by rw [hcoeff]
      _ = stage17_accumulator := stage17_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage17.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] ++ [true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage17_point stage17_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage17.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage17_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] [true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage17_accumulator stage17_accumulator = false ∧
      fault stage17_doubled stage17_point = false ∧
      fault stage17_doubled stage17_doubled = true ∧
      fault stage17_added stage17_added = false := by
    simpa only [fault] using stage17_probe_faults
  exact classify_zero_from_point_receipt fault
    stage17_point stage17_accumulator stage17_doubled stage17_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] hprefix hstate stage17_double stage17_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage17
