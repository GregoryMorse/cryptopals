import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage26

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage26
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage26_classified :
    classify fault stage26_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] = 110964156 := by decide
  have hstate : afterPrefix stage26_point stage26_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] =
      stage26_accumulator := by
    calc
      afterPrefix stage26_point stage26_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] • stage26_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage26_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false]
      _ = 110964156 • stage26_point := by rw [hcoeff]
      _ = stage26_accumulator := stage26_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage26.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] ++ [true, true, true, false, true] := by decide
  have hprefix : oracle fault stage26_point stage26_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage26.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage26_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] [true, true, true, false, true] hfull
  have hpattern : fault stage26_accumulator stage26_accumulator = false ∧
      fault stage26_doubled stage26_point = false ∧
      fault stage26_doubled stage26_doubled = true ∧
      fault stage26_added stage26_added = false := by
    simpa only [fault] using stage26_probe_faults
  exact classify_zero_from_point_receipt fault
    stage26_point stage26_accumulator stage26_doubled stage26_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] hprefix hstate stage26_double stage26_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage26
