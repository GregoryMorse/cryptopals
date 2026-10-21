import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage00

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage00
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage00_classified :
    classify fault stage00_point [] = some false := by
  have hcoeff : coefficient 1 [] = 1 := by decide
  have hstate : afterPrefix stage00_point stage00_point [] =
      stage00_accumulator := by
    calc
      afterPrefix stage00_point stage00_point [] =
          coefficient 1 [] • stage00_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage00_point 1 []
      _ = 1 • stage00_point := by rw [hcoeff]
      _ = stage00_accumulator := stage00_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage00.bits = [] ++ [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage00_point stage00_point [] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage00.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage00_point [] [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage00_accumulator stage00_accumulator = false ∧
      fault stage00_doubled stage00_point = false ∧
      fault stage00_doubled stage00_doubled = true ∧
      fault stage00_added stage00_added = false := by
    simpa only [fault] using stage00_probe_faults
  exact classify_zero_from_point_receipt fault
    stage00_point stage00_accumulator stage00_doubled stage00_added
    [] hprefix hstate stage00_double stage00_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage00
