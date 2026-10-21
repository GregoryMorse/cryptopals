import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage10

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage10
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage10_classified :
    classify fault stage10_point [true, false, true, false, false, true, true, true, false, true] = some true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true] = 1693 := by decide
  have hstate : afterPrefix stage10_point stage10_point [true, false, true, false, false, true, true, true, false, true] =
      stage10_accumulator := by
    calc
      afterPrefix stage10_point stage10_point [true, false, true, false, false, true, true, true, false, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true] • stage10_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage10_point 1 [true, false, true, false, false, true, true, true, false, true]
      _ = 1693 • stage10_point := by rw [hcoeff]
      _ = stage10_accumulator := stage10_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage10.bits = [true, false, true, false, false, true, true, true, false, true] ++ [false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage10_point stage10_point [true, false, true, false, false, true, true, true, false, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage10.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage10_point [true, false, true, false, false, true, true, true, false, true] [false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage10_accumulator stage10_accumulator = false ∧
      fault stage10_doubled stage10_point = false ∧
      fault stage10_doubled stage10_doubled = false ∧
      fault stage10_added stage10_added = true := by
    simpa only [fault] using stage10_probe_faults
  exact classify_one_from_point_receipt fault
    stage10_point stage10_accumulator stage10_doubled stage10_added
    [true, false, true, false, false, true, true, true, false, true] hprefix hstate stage10_double stage10_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage10
