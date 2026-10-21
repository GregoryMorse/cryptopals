import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage15

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage15
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage15_classified :
    classify fault stage15_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] = 54181 := by decide
  have hstate : afterPrefix stage15_point stage15_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] =
      stage15_accumulator := by
    calc
      afterPrefix stage15_point stage15_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] • stage15_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage15_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true]
      _ = 54181 • stage15_point := by rw [hcoeff]
      _ = stage15_accumulator := stage15_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage15.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] ++ [true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage15_point stage15_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage15.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage15_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] [true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage15_accumulator stage15_accumulator = false ∧
      fault stage15_doubled stage15_point = false ∧
      fault stage15_doubled stage15_doubled = true ∧
      fault stage15_added stage15_added = false := by
    simpa only [fault] using stage15_probe_faults
  exact classify_zero_from_point_receipt fault
    stage15_point stage15_accumulator stage15_doubled stage15_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] hprefix hstate stage15_double stage15_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage15
