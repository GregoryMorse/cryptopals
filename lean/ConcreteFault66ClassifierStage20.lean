import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage20

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage20
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage20_classified :
    classify fault stage20_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] = 1733814 := by decide
  have hstate : afterPrefix stage20_point stage20_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] =
      stage20_accumulator := by
    calc
      afterPrefix stage20_point stage20_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] • stage20_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage20_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false]
      _ = 1733814 • stage20_point := by rw [hcoeff]
      _ = stage20_accumulator := stage20_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage20.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] ++ [true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage20_point stage20_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage20.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage20_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] [true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage20_accumulator stage20_accumulator = false ∧
      fault stage20_doubled stage20_point = false ∧
      fault stage20_doubled stage20_doubled = true ∧
      fault stage20_added stage20_added = false := by
    simpa only [fault] using stage20_probe_faults
  exact classify_zero_from_point_receipt fault
    stage20_point stage20_accumulator stage20_doubled stage20_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] hprefix hstate stage20_double stage20_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage20
