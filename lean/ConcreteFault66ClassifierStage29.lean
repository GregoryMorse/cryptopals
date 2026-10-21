import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage29

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage29
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage29_classified :
    classify fault stage29_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] = some true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] = 887713255 := by decide
  have hstate : afterPrefix stage29_point stage29_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] =
      stage29_accumulator := by
    calc
      afterPrefix stage29_point stage29_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] • stage29_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage29_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true]
      _ = 887713255 • stage29_point := by rw [hcoeff]
      _ = stage29_accumulator := stage29_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage29.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] ++ [false, true] := by decide
  have hprefix : oracle fault stage29_point stage29_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage29.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage29_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] [false, true] hfull
  have hpattern : fault stage29_accumulator stage29_accumulator = false ∧
      fault stage29_doubled stage29_point = false ∧
      fault stage29_doubled stage29_doubled = false ∧
      fault stage29_added stage29_added = true := by
    simpa only [fault] using stage29_probe_faults
  exact classify_one_from_point_receipt fault
    stage29_point stage29_accumulator stage29_doubled stage29_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] hprefix hstate stage29_double stage29_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage29
