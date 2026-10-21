import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage24

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage24
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage24_classified :
    classify fault stage24_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] = some true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] = 27741039 := by decide
  have hstate : afterPrefix stage24_point stage24_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] =
      stage24_accumulator := by
    calc
      afterPrefix stage24_point stage24_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] • stage24_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage24_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true]
      _ = 27741039 • stage24_point := by rw [hcoeff]
      _ = stage24_accumulator := stage24_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage24.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] ++ [false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage24_point stage24_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage24.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage24_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] [false, false, true, true, true, false, true] hfull
  have hpattern : fault stage24_accumulator stage24_accumulator = false ∧
      fault stage24_doubled stage24_point = false ∧
      fault stage24_doubled stage24_doubled = false ∧
      fault stage24_added stage24_added = true := by
    simpa only [fault] using stage24_probe_faults
  exact classify_one_from_point_receipt fault
    stage24_point stage24_accumulator stage24_doubled stage24_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] hprefix hstate stage24_double stage24_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage24
