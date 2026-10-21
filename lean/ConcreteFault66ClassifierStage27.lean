import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage27

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage27
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage27_classified :
    classify fault stage27_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] = 221928313 := by decide
  have hstate : afterPrefix stage27_point stage27_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] =
      stage27_accumulator := by
    calc
      afterPrefix stage27_point stage27_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] • stage27_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage27_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true]
      _ = 221928313 • stage27_point := by rw [hcoeff]
      _ = stage27_accumulator := stage27_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage27.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] ++ [true, true, false, true] := by decide
  have hprefix : oracle fault stage27_point stage27_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage27.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage27_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] [true, true, false, true] hfull
  have hpattern : fault stage27_accumulator stage27_accumulator = false ∧
      fault stage27_doubled stage27_point = false ∧
      fault stage27_doubled stage27_doubled = true ∧
      fault stage27_added stage27_added = false := by
    simpa only [fault] using stage27_probe_faults
  exact classify_zero_from_point_receipt fault
    stage27_point stage27_accumulator stage27_doubled stage27_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] hprefix hstate stage27_double stage27_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage27
