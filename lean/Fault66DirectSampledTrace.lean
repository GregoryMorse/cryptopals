import Fault66DirectConstructedTrace
import Fault66SamplerExhaustionBudget
import Fault66ScalarSamplerChoice
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Connect each bounded 256-word raw table to the scalar used by the
constructed direct trace. The raw tables and the six-bit output function are
inputs; their probabilistic laws are separate obligations. -/
namespace Cryptopals.Fault66DirectSampledTrace

open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectRecordedPath
open Cryptopals.Fault66DirectConsumedPath
open Cryptopals.Fault66SourceEventTotal

private abbrev keyBound := Cryptopals.Fault66UniformScalarSampler.scalarBound
private abbrev attempts := Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests := Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point

def good (raw : Raw) : Bool := decide (raw.val < keyBound)

def chosenRaw (table : RawTable) : Option Raw :=
  Cryptopals.Rsa39FirstPrimeLaw.firstGood good (List.ofFn table)

theorem chosen_raw_good (table : RawTable) (raw : Raw)
    (h : chosenRaw table = some raw) : raw.val < keyBound := by
  have hg := Cryptopals.Rsa39FirstPrimeLaw.firstGood_output_good
    good (List.ofFn table) raw h
  exact of_decide_eq_true hg

noncomputable def sampledKey (table : RawTable) : Fin keyBound :=
  if h : ∃ raw, chosenRaw table = some raw then
    ⟨(Classical.choose h).val,
      chosen_raw_good table (Classical.choose h) (Classical.choose_spec h)⟩
  else ⟨0, by decide⟩

theorem sampled_key_matches_first_good (table : RawTable) (raw : Raw)
    (h : chosenRaw table = some raw) :
    (sampledKey table).val = raw.val := by
  unfold sampledKey
  split_ifs with existsRaw
  · have chosen := Classical.choose_spec existsRaw
    have rawEq : raw = Classical.choose existsRaw :=
      Option.some.inj (h.symm.trans chosen)
    exact congrArg Fin.val rawEq.symm
  · exact False.elim (existsRaw ⟨raw, h⟩)

/-- The source loop returns `raw + 1`; the finite key label is exactly `raw`. -/
theorem sampled_scalar_matches_first_good (table : RawTable) (raw : Raw)
    (h : chosenRaw table = some raw) :
    (sampledKey table).val + 1 = raw.val + 1 := by
  rw [sampled_key_matches_first_good table raw h]

def slot (stage : Fin 123) (trial : Fin attempts) : Fin requests :=
  ⟨stage.val * attempts + trial.val, by
    have hs := stage.isLt
    have ht := trial.isLt
    change stage.val * attempts + trial.val < 123 * attempts
    have hstep : stage.val * attempts + trial.val <
        (stage.val + 1) * attempts := by
      calc
        stage.val * attempts + trial.val <
            stage.val * attempts + attempts := Nat.add_lt_add_left ht _
        _ = (stage.val + 1) * attempts := by ring
    have hs1 : stage.val + 1 ≤ 123 := by omega
    have hmul : (stage.val + 1) * attempts ≤ 123 * attempts :=
      Nat.mul_le_mul_right attempts hs1
    exact lt_of_lt_of_le hstep hmul⟩

noncomputable def sampledKeys {Ω : Type*}
    (draws : Fin requests → Ω → RawTable) (ω : Ω)
    (stage : Fin 123) (history : List Nat) : Fin keyBound :=
  if h : history.length < attempts then
    sampledKey (draws (slot stage ⟨history.length, h⟩) ω)
  else ⟨0, by decide⟩

theorem sampled_keys_at {Ω : Type*}
    (draws : Fin requests → Ω → RawTable) (ω : Ω)
    (stage : Fin 123) (history : List Nat)
    (h : history.length < attempts) :
    sampledKeys draws ω stage history =
      sampledKey (draws (slot stage ⟨history.length, h⟩) ω) := by
  simp [sampledKeys, h]

theorem reached_table_has_raw {Ω : Type*}
    (draws : Fin requests → Ω → RawTable) (ω : Ω)
    (hNoExhaustion : ω ∉ samplerExhaustion draws)
    (stage : Fin 123) (trial : Fin attempts) :
    ∃ raw, chosenRaw (draws (slot stage trial) ω) = some raw := by
  have hTable : chosenRaw (draws (slot stage trial) ω) ≠ none := by
    intro hNone
    apply hNoExhaustion
    exact Set.mem_iUnion.mpr ⟨slot stage trial, by
      have hgood :
          (fun raw : Raw => decide (raw.val % (2 * 2 ^ 124) < keyBound)) =
            good := by
        funext raw
        simp only [good, Nat.mod_eq_of_lt raw.isLt]
      change Cryptopals.Rsa39FirstPrimeLaw.firstGood
        (fun raw : Raw => decide (raw.val % (2 * 2 ^ 124) < keyBound))
        (List.ofFn (draws (slot stage trial) ω)) = none
      rw [hgood]
      exact hNone⟩
  cases h : chosenRaw (draws (slot stage trial) ω) with
  | none => exact False.elim (hTable h)
  | some raw => exact ⟨raw, rfl⟩

theorem successful_sampled_candidate {Ω : Type*}
    (draws : Fin requests → Ω → RawTable) (ω : Ω)
    (hNoExhaustion : ω ∉ samplerExhaustion draws)
    (stage : Fin 123) (history : List Nat)
    (h : history.length < attempts) :
    ∃ raw : Raw,
      chosenRaw (draws (slot stage ⟨history.length, h⟩) ω) = some raw ∧
      (sampledKeys draws ω stage history).val + 1 = raw.val + 1 := by
  obtain ⟨raw, hRaw⟩ := reached_table_has_raw draws ω
    hNoExhaustion stage ⟨history.length, h⟩
  refine ⟨raw, hRaw, ?_⟩
  rw [sampled_keys_at draws ω stage history h]
  exact sampled_scalar_matches_first_good _ raw hRaw

theorem sampled_trace_realized {Ω : Type*}
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (draws : Fin requests → Ω → RawTable) (ω : Ω)
    (stage : Fin 123) (outputs : Point × Point →
      Cryptopals.Fault66IdealOutcomeCount.Sample)
    (remaining : Nat) (history : List Nat) :
    RecordedRealization (frames stage)
      (hostPoint (sampledKeys draws ω stage)) (faultOf outputs)
      remaining history
      (hostTrace (frames stage) (sampledKeys draws ω stage)
        outputs remaining history) := by
  exact host_trace_realized (frames stage)
    (sampledKeys draws ω stage) outputs remaining history

end Cryptopals.Fault66DirectSampledTrace
