import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage12

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage12
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage12_classified :
    classify fault stage12_point [true, false, true, false, false, true, true, true, false, true, false, false] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false] = 6772 := by decide
  have hstate : afterPrefix stage12_point stage12_point [true, false, true, false, false, true, true, true, false, true, false, false] =
      stage12_accumulator := by
    calc
      afterPrefix stage12_point stage12_point [true, false, true, false, false, true, true, true, false, true, false, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false] • stage12_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage12_point 1 [true, false, true, false, false, true, true, true, false, true, false, false]
      _ = 6772 • stage12_point := by rw [hcoeff]
      _ = stage12_accumulator := stage12_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage12.bits = [true, false, true, false, false, true, true, true, false, true, false, false] ++ [true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage12_point stage12_point [true, false, true, false, false, true, true, true, false, true, false, false] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage12.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage12_point [true, false, true, false, false, true, true, true, false, true, false, false] [true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage12_accumulator stage12_accumulator = false ∧
      fault stage12_doubled stage12_point = false ∧
      fault stage12_doubled stage12_doubled = true ∧
      fault stage12_added stage12_added = false := by
    simpa only [fault] using stage12_probe_faults
  exact classify_zero_from_point_receipt fault
    stage12_point stage12_accumulator stage12_doubled stage12_added
    [true, false, true, false, false, true, true, true, false, true, false, false] hprefix hstate stage12_double stage12_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage12
