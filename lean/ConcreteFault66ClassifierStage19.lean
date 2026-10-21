import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage19

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage19
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage19_classified :
    classify fault stage19_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] = some true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] = 866907 := by decide
  have hstate : afterPrefix stage19_point stage19_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] =
      stage19_accumulator := by
    calc
      afterPrefix stage19_point stage19_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] • stage19_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage19_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true]
      _ = 866907 • stage19_point := by rw [hcoeff]
      _ = stage19_accumulator := stage19_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage19.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] ++ [false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage19_point stage19_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage19.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage19_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] [false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage19_accumulator stage19_accumulator = false ∧
      fault stage19_doubled stage19_point = false ∧
      fault stage19_doubled stage19_doubled = false ∧
      fault stage19_added stage19_added = true := by
    simpa only [fault] using stage19_probe_faults
  exact classify_one_from_point_receipt fault
    stage19_point stage19_accumulator stage19_doubled stage19_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] hprefix hstate stage19_double stage19_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage19
