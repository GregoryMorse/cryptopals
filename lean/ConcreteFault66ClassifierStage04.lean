import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage04

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage04
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage04_classified :
    classify fault stage04_point [true, false, true, false] = some true := by
  have hcoeff : coefficient 1 [true, false, true, false] = 26 := by decide
  have hstate : afterPrefix stage04_point stage04_point [true, false, true, false] =
      stage04_accumulator := by
    calc
      afterPrefix stage04_point stage04_point [true, false, true, false] =
          coefficient 1 [true, false, true, false] • stage04_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage04_point 1 [true, false, true, false]
      _ = 26 • stage04_point := by rw [hcoeff]
      _ = stage04_accumulator := stage04_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage04.bits = [true, false, true, false] ++ [false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage04_point stage04_point [true, false, true, false] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage04.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage04_point [true, false, true, false] [false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage04_accumulator stage04_accumulator = false ∧
      fault stage04_doubled stage04_point = false ∧
      fault stage04_doubled stage04_doubled = false ∧
      fault stage04_added stage04_added = true := by
    simpa only [fault] using stage04_probe_faults
  exact classify_one_from_point_receipt fault
    stage04_point stage04_accumulator stage04_doubled stage04_added
    [true, false, true, false] hprefix hstate stage04_double stage04_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage04
