import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage23

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage23
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage23_classified :
    classify fault stage23_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] = 13870519 := by decide
  have hstate : afterPrefix stage23_point stage23_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] =
      stage23_accumulator := by
    calc
      afterPrefix stage23_point stage23_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] • stage23_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage23_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true]
      _ = 13870519 • stage23_point := by rw [hcoeff]
      _ = stage23_accumulator := stage23_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage23.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] ++ [true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage23_point stage23_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage23.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage23_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] [true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage23_accumulator stage23_accumulator = false ∧
      fault stage23_doubled stage23_point = false ∧
      fault stage23_doubled stage23_doubled = true ∧
      fault stage23_added stage23_added = false := by
    simpa only [fault] using stage23_probe_faults
  exact classify_zero_from_point_receipt fault
    stage23_point stage23_accumulator stage23_doubled stage23_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] hprefix hstate stage23_double stage23_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage23
