import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage07

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage07
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage07_classified :
    classify fault stage07_point [true, false, true, false, false, true, true] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true] = 211 := by decide
  have hstate : afterPrefix stage07_point stage07_point [true, false, true, false, false, true, true] =
      stage07_accumulator := by
    calc
      afterPrefix stage07_point stage07_point [true, false, true, false, false, true, true] =
          coefficient 1 [true, false, true, false, false, true, true] • stage07_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage07_point 1 [true, false, true, false, false, true, true]
      _ = 211 • stage07_point := by rw [hcoeff]
      _ = stage07_accumulator := stage07_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage07.bits = [true, false, true, false, false, true, true] ++ [true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage07_point stage07_point [true, false, true, false, false, true, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage07.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage07_point [true, false, true, false, false, true, true] [true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage07_accumulator stage07_accumulator = false ∧
      fault stage07_doubled stage07_point = false ∧
      fault stage07_doubled stage07_doubled = true ∧
      fault stage07_added stage07_added = false := by
    simpa only [fault] using stage07_probe_faults
  exact classify_zero_from_point_receipt fault
    stage07_point stage07_accumulator stage07_doubled stage07_added
    [true, false, true, false, false, true, true] hprefix hstate stage07_double stage07_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage07
