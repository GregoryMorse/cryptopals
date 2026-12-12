import Fault66CanonicalHostResult

set_option autoImplicit false
set_option Elab.async false

/-! Specialize the full-width theorem to the actual numeric domain and
    the concrete base point. The probability space is finite, nonempty
    and discrete. The ideal law remains a model of the source. -/
namespace Cryptopals.Fault66ScalarDomain

open MeasureTheory ProbabilityTheory
open ConcreteCurve FaultOracle Fault66CanonicalHostResult
open Fault66CausalResultLaw Fault66CausalOrderedFill Fault66CausalRawRun
open Fault66ConcreteFullWidthResult Fault66ConcreteHostTransfer

/-- In most-significant-first order, omitting the implicit leading one. -/
def suffix : Nat → Nat → List Bool
  | 0, _ => []
  | width + 1, scalar => suffix width (scalar / 2) ++ [decide (scalar % 2 = 1)]

theorem suffix_length (width scalar : Nat) :
    (suffix width scalar).length = width := by
  induction width generalizing scalar with
  | zero => rfl
  | succ width ih => simp [suffix, ih]

theorem suffix_roundtrip (width scalar : Nat)
    (low : 2 ^ width ≤ scalar) (high : scalar < 2 ^ (width + 1)) :
    coefficient 1 (suffix width scalar) = scalar := by
  induction width generalizing scalar with
  | zero =>
    change 1 = scalar
    omega
  | succ width ih =>
    rw [pow_succ] at low
    rw [pow_succ, pow_succ] at high
    have half := ih (scalar / 2) (by omega) (by omega)
    rw [suffix]
    simp only [coefficient, List.foldl_append, List.foldl_cons, List.foldl_nil,
      decide_eq_true_eq] at half ⊢
    split <;> omega

theorem canonical_scalar (scalar : Nat)
    (low : 2 ^ 124 ≤ scalar) (canonical : scalar < challenge60Order) :
    (suffix 124 scalar).length = 124 ∧ coefficient 1 (suffix 124 scalar) = scalar := by
  have limit : challenge60Order < 2 ^ 125 := by decide +kernel
  exact ⟨suffix_length 124 scalar, suffix_roundtrip 124 scalar low (lt_trans canonical limit)⟩

abbrev Point := (curve 11279326).Point
abbrev World := Point × Point → Fault66IdealOutcomeCount.Sample
abbrev Raw := Fin (2 * 2 ^ 124)
abbrev requests := Fault66AdaptiveHazardBudget.allocatedTrials
abbrev RawTape := FirstAcceptedSpliceSequence.Tape Raw (256 * requests)
abbrev RawSource := RawTape × World
private abbrev RawTable := Fin 256 → Raw
private abbrev IndexedSource := (Fin requests → RawTable) × World

noncomputable local instance : Fintype World := Fintype.ofFinite _
local instance : MeasurableSpace RawSource := ⊤
local instance : MeasurableSingletonClass RawSource := ⟨fun _ => trivial⟩
local instance : MeasurableSpace IndexedSource := ⊤
local instance : MeasurableSingletonClass IndexedSource := ⟨fun _ => trivial⟩
local instance : MeasurableSpace RawTable := ⊤
local instance : MeasurableSingletonClass RawTable := ⟨fun _ => trivial⟩

theorem source_mass_one :
    uniformOn (Set.univ : Set RawSource) Set.univ = 1 := by
  exact measure_univ

/-- No supplied bit list, base point, point equation or ambient probability
    typeclasses are required. The only hypotheses specify the scalar range. -/
theorem scalar_wrong_or_missing_at_most_target (scalar : Nat)
    (low : 2 ^ 124 ≤ scalar) (canonical : scalar < challenge60Order) :
    (uniformOn (Set.univ : Set RawSource)).real
      {source | stoppedHostResult source.2 (suffix 124 scalar) challenge60BasePoint
        (scalar • challenge60BasePoint)
        (rawSummary (run source.2 (suffix 124 scalar) requests [] source.1.val)) ≠
          some scalar} ≤ (1 : ℝ) / 2 ^ 128 := by
  obtain ⟨len, roundtrip⟩ := canonical_scalar scalar low canonical
  have result := canonical_full_width_wrong_or_missing_at_most_target
    (suffix 124 scalar) len (roundtrip.symm ▸ canonical) challenge60BasePoint
    (scalar • challenge60BasePoint) challenge60_base_nonzero (by rw [roundtrip])
  rw [roundtrip] at result
  exact result

/-- The same numeric statement for any implementation satisfying the two
    published return contracts. These conditions concern deterministic
    results on a given source, and include the sampler refusal path. -/
theorem scalar_host_wrong_or_missing_at_most_target (scalar : Nat)
    (low : 2 ^ 124 ≤ scalar) (canonical : scalar < challenge60Order)
    (hostResult : RawSource → Option Nat)
    (onSampler : ∀ source : RawSource,
      (rawSummary (run source.2 (suffix 124 scalar) requests [] source.1.val)).reason =
        StopReason.sampler → hostResult source = none)
    (onController : ∀ source : RawSource,
      (rawSummary (run source.2 (suffix 124 scalar) requests [] source.1.val)).reason ≠
        StopReason.sampler →
      hostResult source =
        (replayedResult source.2 (suffix 124 scalar) challenge60BasePoint
          (scalar • challenge60BasePoint)
          (rawSummary (run source.2 (suffix 124 scalar) requests [] source.1.val))).1) :
    (uniformOn (Set.univ : Set RawSource)).real
      {source | hostResult source ≠ some scalar} ≤ (1 : ℝ) / 2 ^ 128 := by
  obtain ⟨len, roundtrip⟩ := canonical_scalar scalar low canonical
  have result := canonical_full_width_host_wrong_or_missing_at_most_target
    (suffix 124 scalar) len (roundtrip.symm ▸ canonical) challenge60BasePoint
    (scalar • challenge60BasePoint) challenge60_base_nonzero (by rw [roundtrip])
    hostResult onSampler onController
  rw [roundtrip] at result
  exact result

end Cryptopals.Fault66ScalarDomain
