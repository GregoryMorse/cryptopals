import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage13

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage13
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage13_classified :
    classify fault stage13_point [true, false, true, false, false, true, true, true, false, true, false, false, true] = some true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true] = 13545 := by decide
  have hstate : afterPrefix stage13_point stage13_point [true, false, true, false, false, true, true, true, false, true, false, false, true] =
      stage13_accumulator := by
    calc
      afterPrefix stage13_point stage13_point [true, false, true, false, false, true, true, true, false, true, false, false, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true] • stage13_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage13_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true]
      _ = 13545 • stage13_point := by rw [hcoeff]
      _ = stage13_accumulator := stage13_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage13.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true] ++ [false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage13_point stage13_point [true, false, true, false, false, true, true, true, false, true, false, false, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage13.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage13_point [true, false, true, false, false, true, true, true, false, true, false, false, true] [false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage13_accumulator stage13_accumulator = false ∧
      fault stage13_doubled stage13_point = false ∧
      fault stage13_doubled stage13_doubled = false ∧
      fault stage13_added stage13_added = true := by
    simpa only [fault] using stage13_probe_faults
  exact classify_one_from_point_receipt fault
    stage13_point stage13_accumulator stage13_doubled stage13_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true] hprefix hstate stage13_double stage13_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage13
