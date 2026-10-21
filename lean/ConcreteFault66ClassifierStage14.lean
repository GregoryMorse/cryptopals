import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage14

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage14
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage14_classified :
    classify fault stage14_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false] = 27090 := by decide
  have hstate : afterPrefix stage14_point stage14_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false] =
      stage14_accumulator := by
    calc
      afterPrefix stage14_point stage14_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false] • stage14_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage14_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false]
      _ = 27090 • stage14_point := by rw [hcoeff]
      _ = stage14_accumulator := stage14_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage14.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false] ++ [true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage14_point stage14_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage14.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage14_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false] [true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage14_accumulator stage14_accumulator = false ∧
      fault stage14_doubled stage14_point = false ∧
      fault stage14_doubled stage14_doubled = true ∧
      fault stage14_added stage14_added = false := by
    simpa only [fault] using stage14_probe_faults
  exact classify_zero_from_point_receipt fault
    stage14_point stage14_accumulator stage14_doubled stage14_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false] hprefix hstate stage14_double stage14_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage14
