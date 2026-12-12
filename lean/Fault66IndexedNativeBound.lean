import Fault66ActualNativeResult

set_option autoImplicit false
set_option Elab.async false

/-! Apply the complete indexed-source bound to the source-shaped native loop.
    The uniform ideal-world source and coordinate laws are displayed premises;
    the separate raw-tape and literal-host joins follow elsewhere. -/
namespace Cryptopals.Fault66IndexedNativeBound

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ActualSourceResultTransfer
open Cryptopals.Fault66ActualNativeResult
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66PostLeadingBits

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Source := (Fin requests → RawTable) × World

theorem indexed_native_wrong_or_missing_at_most_target
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (length : full.length = 124)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (drawLaw : ∀ index : Fin requests,
      HasLaw (fun source : Source => source.1 index)
        (uniformOn (Set.univ : Set RawTable))
        (uniformOn (Set.univ : Set Source)))
    (base publicPoint : Point) (secret : Nat)
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1
      (expectedBits (bitAt full) 123 0) +
        (if bitAt full 123 then 1 else 0)) :
    (uniformOn (Set.univ : Set Source)).real
      {source | actualNativeHostResult templates full base publicPoint
        source ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  exact actual_result_wrong_or_missing_at_most_target
    templates full length templateKnown templateFull drawLaw
    base publicPoint secret nonzero given encoded
    (actualNativeHostResult templates full base publicPoint)
    (by
      intro source _
      exact actual_native_host_eq_ideal templates full
        base publicPoint source)

end Cryptopals.Fault66IndexedNativeBound
