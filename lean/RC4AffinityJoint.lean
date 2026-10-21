import RC4Affinity
import Mathlib.Data.Fin.SuccPred

/-! A finite joint experiment connects per-byte likelihood bounds to a
    whole-cookie event without assuming independence between positions. -/
namespace Cryptopals.RC4AffinityJoint

abbrev Byte := Fin 256

noncomputable def eventMass {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (event : Ω → Prop) : ℝ := by
  classical
  exact ∑ outcome : Ω, if event outcome then mass outcome else 0

theorem event_mass_le_union {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    {Index : Type*} [Fintype Index] (events : Index → Ω → Prop) :
    eventMass mass (fun outcome => ∃ index, events index outcome) ≤
      ∑ index : Index, eventMass mass (events index) := by
  classical
  unfold eventMass
  rw [Finset.sum_comm]
  apply Finset.sum_le_sum
  intro outcome _
  by_cases found : ∃ index, events index outcome
  · obtain ⟨index, hit⟩ := found
    have single : mass outcome ≤
        ∑ candidate : Index, if events candidate outcome then mass outcome else 0 := by
      have nonnegative_term : ∀ candidate ∈ (Finset.univ : Finset Index),
          0 ≤ if events candidate outcome then mass outcome else 0 := by
        intro candidate _
        split_ifs <;> simp [nonnegative outcome]
      have := Finset.single_le_sum nonnegative_term (Finset.mem_univ index)
      simpa [hit] using this
    simpa [show ∃ index, events index outcome from ⟨index, hit⟩] using single
  · have nonnegative_sum :
        0 ≤ ∑ candidate : Index,
          if events candidate outcome then mass outcome else 0 := by
      apply Finset.sum_nonneg
      intro candidate _
      split_ifs <;> simp [nonnegative outcome]
    simpa [found] using nonnegative_sum

theorem event_mass_mono {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (first second : Ω → Prop)
    (included : ∀ outcome, first outcome → second outcome) :
    eventMass mass first ≤ eventMass mass second := by
  classical
  unfold eventMass
  apply Finset.sum_le_sum
  intro outcome _
  by_cases hit : first outcome
  · simp [hit, included outcome hit]
  · by_cases next : second outcome
    · simp [hit, next, nonnegative outcome]
    · simp [hit, next]

def idealScore (p : Byte → ℝ) {n : Nat}
    (ciphertext : Fin n → Byte) (candidate : Byte) : ℝ :=
  ∏ i : Fin n, p (ciphertext i ^^^ candidate)

theorem wrong_ideal_winner_covered
    (p : Byte → ℝ) (sample : Fin n → Byte)
    (plaintext selected : Byte)
    (maximal : ∀ candidate,
      idealScore p (fun i => sample i ^^^ plaintext) candidate ≤
        idealScore p (fun i => sample i ^^^ plaintext) selected)
    (wrong : selected ≠ plaintext) :
    ∃ rival : Fin 255,
      RC4Affinity.wrongBeatsTrue p (Fin.succ rival) sample := by
  have delta_ne_zero : plaintext ^^^ selected ≠ 0 := by
    intro zero
    have same := congrArg (fun value : Byte => value ^^^ selected) zero
    have equal : plaintext = selected := by
      simpa [Fin.xor_assoc (by decide : 256 = 2 ^ 8),
        Fin.xor_self, Fin.xor_comm] using same
    exact wrong equal.symm
  obtain ⟨rival, equal⟩ := Fin.exists_succ_eq_of_ne_zero delta_ne_zero
  refine ⟨rival, ?_⟩
  have bound := maximal plaintext
  simpa [RC4Affinity.wrongBeatsTrue, RC4Affinity.sampleWeight,
    idealScore, ← equal, Fin.xor_assoc (by decide : 256 = 2 ^ 8),
    Fin.xor_self] using bound

theorem single_event_mass_eq_badMass
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (sample : Ω → Fin 30 → Fin n → Byte)
    (p : Fin 30 → Byte → ℝ) (position : Fin 30) (delta : Byte)
    (marginal : ∀ samples : Fin n → Byte,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples) :
    eventMass mass (fun outcome =>
      RC4Affinity.wrongBeatsTrue (p position) delta (sample outcome position)) =
      RC4Affinity.badMass (p position) delta n := by
  classical
  unfold eventMass RC4Affinity.badMass
  calc
    (∑ outcome : Ω,
      if RC4Affinity.wrongBeatsTrue (p position) delta
          (sample outcome position) then mass outcome else 0) =
        ∑ outcome : Ω, ∑ samples : Fin n → Byte,
          if sample outcome position = samples then
            (if RC4Affinity.wrongBeatsTrue (p position) delta samples then
              mass outcome else 0) else 0 := by simp
    _ = ∑ samples : Fin n → Byte, ∑ outcome : Ω,
          if sample outcome position = samples then
            (if RC4Affinity.wrongBeatsTrue (p position) delta samples then
              mass outcome else 0) else 0 := Finset.sum_comm
    _ = ∑ samples : Fin n → Byte,
          if RC4Affinity.wrongBeatsTrue (p position) delta samples then
            RC4Affinity.sampleWeight (p position) samples else 0 := by
      apply Finset.sum_congr rfl
      intro samples _
      split_ifs with bad
      · rw [← marginal samples]
        unfold eventMass
        apply Finset.sum_congr rfl
        intro outcome _
        by_cases equal : sample outcome position = samples
        · simp [equal]
        · simp [equal]
      · simp

theorem whole_wrong_event_mass_le_aggregate
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin n → Byte)
    (p : Fin 30 → Byte → ℝ) (delta : Fin 255 → Byte)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples) :
    eventMass mass (fun outcome => ∃ position : Fin 30, ∃ rival : Fin 255,
      RC4Affinity.wrongBeatsTrue (p position) (delta rival)
        (sample outcome position)) ≤
      ∑ position : Fin 30, ∑ rival : Fin 255,
        RC4Affinity.badMass (p position) (delta rival) n := by
  let events : (Fin 30 × Fin 255) → Ω → Prop := fun pair outcome =>
    RC4Affinity.wrongBeatsTrue (p pair.1) (delta pair.2)
      (sample outcome pair.1)
  calc
    eventMass mass (fun outcome => ∃ position : Fin 30, ∃ rival : Fin 255,
      RC4Affinity.wrongBeatsTrue (p position) (delta rival)
        (sample outcome position)) =
        eventMass mass (fun outcome => ∃ pair, events pair outcome) := by
      congr 1
      funext outcome
      simp [events]
    _ ≤ ∑ pair, eventMass mass (events pair) :=
      event_mass_le_union mass nonnegative events
    _ = ∑ position : Fin 30, ∑ rival : Fin 255,
          RC4Affinity.badMass (p position) (delta rival) n := by
      rw [Fintype.sum_prod_type]
      apply Finset.sum_congr rfl
      intro position _
      apply Finset.sum_congr rfl
      intro rival _
      exact single_event_mass_eq_badMass mass sample p position (delta rival)
        (marginal position)

theorem whole_wrong_event_mass_128
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (mass_nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin n → Byte)
    (p : Fin 30 → Byte → ℝ) (delta : Fin 255 → Byte)
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples)
    (p_nonnegative : ∀ position value, 0 ≤ p position value)
    (a : ℝ)
    (affinity_cap : ∀ position rival,
      RC4Affinity.affinity (p position) (delta rival) ≤ a)
    (budget : 7650 * a ^ n ≤ (1 / 2 : ℝ) ^ 128) :
    eventMass mass (fun outcome => ∃ position : Fin 30, ∃ rival : Fin 255,
      RC4Affinity.wrongBeatsTrue (p position) (delta rival)
        (sample outcome position)) ≤ (1 / 2 : ℝ) ^ 128 := by
  exact (whole_wrong_event_mass_le_aggregate mass mass_nonnegative sample p
    delta marginal).trans
    (RC4Affinity.aggregate_rival_mass_128 p delta n a p_nonnegative affinity_cap budget)

/-- Ideal known-distribution maximum likelihood recovers all 30 bytes except
    on an event bounded by the 7,650-rival affinity budget. Positions may be
    correlated; each position's n-sample marginal has the stated product law. -/
theorem ideal_cookie_wrong_mass_128
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (mass_nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 30 → Fin n → Byte)
    (p : Fin 30 → Byte → ℝ) (plaintext : Fin 30 → Byte)
    (selected : Ω → Fin 30 → Byte)
    (maximal : ∀ outcome position candidate,
      idealScore (p position)
        (fun i => sample outcome position i ^^^ plaintext position) candidate ≤
      idealScore (p position)
        (fun i => sample outcome position i ^^^ plaintext position)
        (selected outcome position))
    (marginal : ∀ position samples,
      eventMass mass (fun outcome => sample outcome position = samples) =
        RC4Affinity.sampleWeight (p position) samples)
    (p_nonnegative : ∀ position value, 0 ≤ p position value)
    (a : ℝ)
    (affinity_cap : ∀ position rival,
      RC4Affinity.affinity (p position) (Fin.succ rival) ≤ a)
    (budget : 7650 * a ^ n ≤ (1 / 2 : ℝ) ^ 128) :
    eventMass mass (fun outcome => ∃ position : Fin 30,
      selected outcome position ≠ plaintext position) ≤
      (1 / 2 : ℝ) ^ 128 := by
  have covered (outcome : Ω)
      (wrong : ∃ position : Fin 30,
        selected outcome position ≠ plaintext position) :
      ∃ position : Fin 30, ∃ rival : Fin 255,
        RC4Affinity.wrongBeatsTrue (p position) (Fin.succ rival)
          (sample outcome position) := by
    obtain ⟨position, unequal⟩ := wrong
    obtain ⟨rival, beats⟩ := wrong_ideal_winner_covered
      (p position) (sample outcome position)
      (plaintext position) (selected outcome position)
      (maximal outcome position) unequal
    exact ⟨position, rival, beats⟩
  exact (event_mass_mono mass mass_nonnegative _ _ covered).trans
    (whole_wrong_event_mass_128 mass mass_nonnegative sample p Fin.succ
      marginal p_nonnegative a affinity_cap budget)

end Cryptopals.RC4AffinityJoint
