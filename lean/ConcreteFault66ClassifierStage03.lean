import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage03

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage03
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage03_classified :
    classify fault stage03_point [true, false, true] = some true := by
  have hcoeff : coefficient 1 [true, false, true] = 13 := by decide
  have hstate : afterPrefix stage03_point stage03_point [true, false, true] =
      stage03_accumulator := by
    calc
      afterPrefix stage03_point stage03_point [true, false, true] =
          coefficient 1 [true, false, true] • stage03_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage03_point 1 [true, false, true]
      _ = 13 • stage03_point := by rw [hcoeff]
      _ = stage03_accumulator := stage03_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage03.bits = [true, false, true] ++ [false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage03_point stage03_point [true, false, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage03.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage03_point [true, false, true] [false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage03_accumulator stage03_accumulator = false ∧
      fault stage03_doubled stage03_point = false ∧
      fault stage03_doubled stage03_doubled = false ∧
      fault stage03_added stage03_added = true := by
    simpa only [fault] using stage03_probe_faults
  exact classify_one_from_point_receipt fault
    stage03_point stage03_accumulator stage03_doubled stage03_added
    [true, false, true] hprefix hstate stage03_double stage03_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage03
