import Fault66DirectSampledTrace

set_option autoImplicit false
set_option Elab.async false

/-! The model counts exhaustion of every reserved table, even unvisited ones.
Thus any actual bounded-draw abort at a represented slot is contained in the
modeled event. Complete host agreement is needed only off that event. -/
namespace Cryptopals.Fault66AbortOverapprox

open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66SourceEventTotal

private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem exhausted_slot_mem_sampler_event {Ω : Type*}
    (draws : Fin requests → Ω → RawTable)
    (sample : Ω) (index : Fin requests)
    (exhausted : chosenRaw (draws index sample) = none) :
    sample ∈ samplerExhaustion draws := by
  apply Set.mem_iUnion.mpr
  refine ⟨index, ?_⟩
  have sameGood :
      (fun raw : Raw => decide
        (raw.val % (2 * 2 ^ 124) <
          Cryptopals.Fault66UniformScalarSampler.scalarBound)) =
        good := by
    funext raw
    simp only [good, Nat.mod_eq_of_lt raw.isLt]
  change Cryptopals.Rsa39FirstPrimeLaw.firstGood
    (fun raw : Raw => decide
      (raw.val % (2 * 2 ^ 124) <
        Cryptopals.Fault66UniformScalarSampler.scalarBound))
    (List.ofFn (draws index sample)) = none
  rw [sameGood]
  exact exhausted

theorem clean_sample_has_no_exhausted_slot {Ω : Type*}
    (draws : Fin requests → Ω → RawTable)
    (sample : Ω) (clean : sample ∉ samplerExhaustion draws)
    (index : Fin requests) :
    ∃ raw : Raw, chosenRaw (draws index sample) = some raw := by
  cases chosen : chosenRaw (draws index sample) with
  | none => exact False.elim (clean
      (exhausted_slot_mem_sampler_event draws sample index chosen))
  | some raw => exact ⟨raw, rfl⟩

theorem represented_abort_subset_sampler_event {Ω : Type*}
    (draws : Fin requests → Ω → RawTable)
    (actualAbort : Set Ω)
    (represented : ∀ sample ∈ actualAbort,
      ∃ index : Fin requests,
        chosenRaw (draws index sample) = none) :
    actualAbort ⊆ samplerExhaustion draws := by
  intro sample aborted
  obtain ⟨index, exhausted⟩ := represented sample aborted
  exact exhausted_slot_mem_sampler_event draws sample index exhausted

end Cryptopals.Fault66AbortOverapprox
