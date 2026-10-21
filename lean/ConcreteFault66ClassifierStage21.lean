import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage21

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage21
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage21_classified :
    classify fault stage21_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] = 3467629 := by decide
  have hstate : afterPrefix stage21_point stage21_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] =
      stage21_accumulator := by
    calc
      afterPrefix stage21_point stage21_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] • stage21_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage21_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true]
      _ = 3467629 • stage21_point := by rw [hcoeff]
      _ = stage21_accumulator := stage21_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage21.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] ++ [true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage21_point stage21_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage21.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage21_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] [true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage21_accumulator stage21_accumulator = false ∧
      fault stage21_doubled stage21_point = false ∧
      fault stage21_doubled stage21_doubled = true ∧
      fault stage21_added stage21_added = false := by
    simpa only [fault] using stage21_probe_faults
  exact classify_zero_from_point_receipt fault
    stage21_point stage21_accumulator stage21_doubled stage21_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] hprefix hstate stage21_double stage21_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage21
