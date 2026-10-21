import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage16

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage16
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage16_classified :
    classify fault stage16_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] = some true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] = 108363 := by decide
  have hstate : afterPrefix stage16_point stage16_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] =
      stage16_accumulator := by
    calc
      afterPrefix stage16_point stage16_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] • stage16_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage16_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true]
      _ = 108363 • stage16_point := by rw [hcoeff]
      _ = stage16_accumulator := stage16_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage16.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] ++ [false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage16_point stage16_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage16.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage16_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] [false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage16_accumulator stage16_accumulator = false ∧
      fault stage16_doubled stage16_point = false ∧
      fault stage16_doubled stage16_doubled = false ∧
      fault stage16_added stage16_added = true := by
    simpa only [fault] using stage16_probe_faults
  exact classify_one_from_point_receipt fault
    stage16_point stage16_accumulator stage16_doubled stage16_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] hprefix hstate stage16_double stage16_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage16
