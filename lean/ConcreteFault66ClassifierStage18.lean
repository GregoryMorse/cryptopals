import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage18

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage18
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage18_classified :
    classify fault stage18_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] = 433453 := by decide
  have hstate : afterPrefix stage18_point stage18_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] =
      stage18_accumulator := by
    calc
      afterPrefix stage18_point stage18_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] • stage18_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage18_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true]
      _ = 433453 • stage18_point := by rw [hcoeff]
      _ = stage18_accumulator := stage18_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage18.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] ++ [true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage18_point stage18_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage18.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage18_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] [true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage18_accumulator stage18_accumulator = false ∧
      fault stage18_doubled stage18_point = false ∧
      fault stage18_doubled stage18_doubled = true ∧
      fault stage18_added stage18_added = false := by
    simpa only [fault] using stage18_probe_faults
  exact classify_zero_from_point_receipt fault
    stage18_point stage18_accumulator stage18_doubled stage18_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] hprefix hstate stage18_double stage18_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage18
