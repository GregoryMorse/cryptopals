import RC4FixedReferenceTail
import RC4AffinityJoint

/-! Push a joint experiment's per-position product marginals through any
    finite sample event. This separates the probability bookkeeping from
    the concrete RC4 reference-table arithmetic. -/
namespace Cryptopals.RC4ReferenceEventPushforward

open Cryptopals.RC4AffinityJoint
open Classical

abbrev Byte := Fin 256

theorem single_event_mass_eq_sample_sum
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (sample : Ω → Fin 30 → Fin n → Byte)
    (p : Fin 30 → Byte → ℝ) (position : Fin 30)
    (event : (Fin n → Byte) → Prop)
    (marginal : ∀ samples : Fin n → Byte,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples) :
    eventMass mass (fun outcome => event (sample outcome position)) =
      ∑ samples : Fin n → Byte,
        if event samples then RC4Affinity.sampleWeight (p position) samples else 0 := by
  classical
  unfold eventMass
  calc
    (∑ outcome : Ω,
      if event (sample outcome position) then mass outcome else 0) =
        ∑ outcome : Ω, ∑ samples : Fin n → Byte,
          if sample outcome position = samples then
            (if event samples then mass outcome else 0) else 0 := by simp
    _ = ∑ samples : Fin n → Byte, ∑ outcome : Ω,
          if sample outcome position = samples then
            (if event samples then mass outcome else 0) else 0 := Finset.sum_comm
    _ = ∑ samples : Fin n → Byte,
          if event samples then
            RC4Affinity.sampleWeight (p position) samples else 0 := by
      apply Finset.sum_congr rfl
      intro samples _
      split_ifs with hit
      · rw [← marginal samples]
        unfold eventMass
        apply Finset.sum_congr rfl
        intro outcome _
        by_cases equal : sample outcome position = samples
        · simp [equal]
        · simp [equal]
      · simp

theorem whole_event_mass_le_sample_sums
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin n → Byte)
    (p : Fin 30 → Byte → ℝ)
    (event : Fin 30 → Fin 255 → (Fin n → Byte) → Prop)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      ∃ rival : Fin 255, event position rival (sample outcome position)) ≤
      ∑ position : Fin 30, ∑ rival : Fin 255,
        ∑ samples : Fin n → Byte,
          if event position rival samples then
            RC4Affinity.sampleWeight (p position) samples else 0 := by
  let events : (Fin 30 × Fin 255) → Ω → Prop := fun pair outcome =>
    event pair.1 pair.2 (sample outcome pair.1)
  calc
    eventMass mass (fun outcome => ∃ position : Fin 30,
      ∃ rival : Fin 255, event position rival (sample outcome position)) =
        eventMass mass (fun outcome => ∃ pair, events pair outcome) := by
      congr 1
      funext outcome
      simp [events]
    _ ≤ ∑ pair, eventMass mass (events pair) :=
      event_mass_le_union mass nonnegative events
    _ = ∑ position : Fin 30, ∑ rival : Fin 255,
          ∑ samples : Fin n → Byte,
            if event position rival samples then
              RC4Affinity.sampleWeight (p position) samples else 0 := by
      rw [Fintype.sum_prod_type]
      apply Finset.sum_congr rfl
      intro position _
      apply Finset.sum_congr rfl
      intro rival _
      exact single_event_mass_eq_sample_sum mass sample p position
        (event position rival) (marginal position)

theorem whole_near_reference_event_mass_le_aggregate
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin n → Byte)
    (p q : Fin 30 → Byte → ℝ) (delta : Fin 255 → Byte)
    (threshold : ℝ)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      ∃ rival : Fin 255,
        Real.exp (-threshold) ≤
          RC4FixedReferenceTail.referenceRatio (q position) (delta rival)
            (sample outcome position)) ≤
      ∑ position : Fin 30, ∑ rival : Fin 255,
        RC4FixedReferenceTail.referenceNearBadMass
          (p position) (q position) (delta rival) n threshold := by
  simpa only [RC4FixedReferenceTail.referenceNearBadMass] using
    (whole_event_mass_le_sample_sums mass nonnegative sample p
      (fun position rival samples =>
        Real.exp (-threshold) ≤
          RC4FixedReferenceTail.referenceRatio (q position) (delta rival) samples)
      marginal)

end Cryptopals.RC4ReferenceEventPushforward
