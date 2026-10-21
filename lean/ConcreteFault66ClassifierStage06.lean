import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage06

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage06
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage06_classified :
    classify fault stage06_point [true, false, true, false, false, true] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true] = 105 := by decide
  have hstate : afterPrefix stage06_point stage06_point [true, false, true, false, false, true] =
      stage06_accumulator := by
    calc
      afterPrefix stage06_point stage06_point [true, false, true, false, false, true] =
          coefficient 1 [true, false, true, false, false, true] • stage06_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage06_point 1 [true, false, true, false, false, true]
      _ = 105 • stage06_point := by rw [hcoeff]
      _ = stage06_accumulator := stage06_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage06.bits = [true, false, true, false, false, true] ++ [true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage06_point stage06_point [true, false, true, false, false, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage06.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage06_point [true, false, true, false, false, true] [true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage06_accumulator stage06_accumulator = false ∧
      fault stage06_doubled stage06_point = false ∧
      fault stage06_doubled stage06_doubled = true ∧
      fault stage06_added stage06_added = false := by
    simpa only [fault] using stage06_probe_faults
  exact classify_zero_from_point_receipt fault
    stage06_point stage06_accumulator stage06_doubled stage06_added
    [true, false, true, false, false, true] hprefix hstate stage06_double stage06_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage06
