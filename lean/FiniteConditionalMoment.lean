import FiniteRationalProgress

set_option autoImplicit false

/-! Finite conditional first-moment bounds and exact first-fault accounting.
Each history observation partitions the same finite seed space. -/
namespace Cryptopals.FiniteConditionalMoment

open scoped BigOperators
open FiniteRationalProgress

variable {Ω : Type*} [Fintype Ω]

def mass (weight : Ω → Nat) : Nat :=
  ∑ seed : Ω, weight seed

noncomputable def fiberMass {H : Type*} (observe : Ω → H) (weight : Ω → Nat) (state : H) : Nat := by
  classical
  exact ∑ seed ∈ Finset.univ.filter (fun seed => observe seed = state), weight seed

theorem sum_fiber_mass {H : Type*} [Fintype H] (observe : Ω → H) (weight : Ω → Nat) :
    (∑ state : H, fiberMass observe weight state) = mass weight := by
  classical
  simpa [fiberMass, mass] using
    (Finset.sum_fiberwise_eq_sum_filter (Finset.univ : Finset Ω)
      (Finset.univ : Finset H) observe weight)

theorem conditional_contraction {H : Type*} [Fintype H] (observe : Ω → H)
    (before after : Ω → Nat) (scale retain : Nat)
    (localBound : ∀ state, scale * fiberMass observe after state ≤ retain * fiberMass observe before state) :
    scale * mass after ≤ retain * mass before := by
  rw [← sum_fiber_mass observe after, ← sum_fiber_mass observe before, Finset.mul_sum, Finset.mul_sum]
  exact Finset.sum_le_sum (fun state _ => localBound state)

theorem iterated_contraction (weight : Nat → Ω → Nat) (scale retain : Nat → Nat) (steps : Nat)
    (step : ∀ i < steps, scale i * mass (weight (i + 1)) ≤ retain i * mass (weight i)) :
    (∏ i ∈ Finset.range steps, scale i) * mass (weight steps) ≤
      (∏ i ∈ Finset.range steps, retain i) * mass (weight 0) := by
  induction steps with
  | zero => simp
  | succ steps ih =>
    let full := ∏ i ∈ Finset.range steps, scale i
    let kept := ∏ i ∈ Finset.range steps, retain i
    have prior : full * mass (weight steps) ≤ kept * mass (weight 0) :=
      ih (fun i within => step i (within.trans (Nat.lt_succ_self _)))
    have next := step steps (Nat.lt_succ_self _)
    rw [Finset.prod_range_succ, Finset.prod_range_succ]
    change (full * scale steps) * mass (weight (steps + 1)) ≤ (kept * retain steps) * mass (weight 0)
    calc
      _ = full * (scale steps * mass (weight (steps + 1))) := Nat.mul_assoc ..
      _ ≤ full * (retain steps * mass (weight steps)) := Nat.mul_le_mul_left _ next
      _ = retain steps * (full * mass (weight steps)) := by ac_rfl
      _ ≤ retain steps * (kept * mass (weight 0)) := Nat.mul_le_mul_left _ prior
      _ = _ := by ac_rfl

noncomputable def events (event : Ω → Prop) : Finset Ω := by
  classical
  exact Finset.univ.filter event

theorem mem_events (event : Ω → Prop) (seed : Ω) :
    seed ∈ events event ↔ event seed := by
  classical
  simp [events]

noncomputable def indicator (event : Ω → Prop) (seed : Ω) : Nat := by
  classical
  exact if event seed then 1 else 0

theorem mass_indicator (event : Ω → Prop) : mass (indicator event) = (events event).card := by
  classical
  unfold mass indicator events
  rw [Finset.card_eq_sum_ones, Finset.sum_filter]

def Faulted (fault : Nat → Ω → Prop) (steps : Nat) (seed : Ω) : Prop :=
  ∃ i < steps, fault i seed

def FirstFault (fault : Nat → Ω → Prop) (i : Nat) (seed : Ω) : Prop :=
  fault i seed ∧ ¬ Faulted fault i seed

def Unfinished (fault : Nat → Ω → Prop) (rank : Nat → Ω → Nat) (steps : Nat) (seed : Ω) : Prop :=
  0 < rank steps seed ∧ ¬ Faulted fault steps seed

def Failed (fault : Nat → Ω → Prop) (rank : Nat → Ω → Nat) (steps : Nat) (seed : Ω) : Prop :=
  Faulted fault steps seed ∨ 0 < rank steps seed

noncomputable def liveRank (fault : Nat → Ω → Prop) (rank : Nat → Ω → Nat) (steps : Nat) (seed : Ω) : Nat := by
  classical
  exact if Faulted fault steps seed then 0 else rank steps seed

omit [Fintype Ω] in
private theorem faulted_succ (fault : Nat → Ω → Prop) (steps : Nat) (seed : Ω) :
    Faulted fault (steps + 1) seed ↔ Faulted fault steps seed ∨ FirstFault fault steps seed := by
  constructor
  · rintro ⟨i, within, alarm⟩
    by_cases prior : Faulted fault steps seed
    · exact Or.inl prior
    · have last : i = steps := by
        by_contra mismatch
        exact prior ⟨i, by omega, alarm⟩
      subst i
      exact Or.inr ⟨alarm, prior⟩
  · rintro (⟨i, within, alarm⟩ | ⟨alarm, _⟩)
    · exact ⟨i, within.trans (Nat.lt_succ_self _), alarm⟩
    · exact ⟨steps, Nat.lt_succ_self _, alarm⟩

theorem first_fault_count (fault : Nat → Ω → Prop) (steps : Nat) :
    (events (Faulted fault steps)).card =
      ∑ i ∈ Finset.range steps, (events (FirstFault fault i)).card := by
  classical
  induction steps with
  | zero => simp [events, Faulted]
  | succ steps ih =>
    have split : events (Faulted fault (steps + 1)) =
        events (Faulted fault steps) ∪ events (FirstFault fault steps) := by
      ext seed
      simpa only [mem_events, Finset.mem_union] using faulted_succ fault steps seed
    have disjoint : Disjoint (events (Faulted fault steps)) (events (FirstFault fault steps)) := by
      apply Finset.disjoint_left.mpr
      intro seed before now
      exact ((mem_events (FirstFault fault steps) seed).mp now).2
        ((mem_events (Faulted fault steps) seed).mp before)
    rw [split, Finset.card_union_of_disjoint disjoint, ih, Finset.sum_range_succ]

theorem failed_count (fault : Nat → Ω → Prop) (rank : Nat → Ω → Nat) (steps : Nat) :
    (events (Failed fault rank steps)).card =
      (events (Faulted fault steps)).card + (events (Unfinished fault rank steps)).card := by
  classical
  have split : events (Failed fault rank steps) =
      events (Faulted fault steps) ∪ events (Unfinished fault rank steps) := by
    ext seed
    simp only [mem_events, Finset.mem_union, Failed, Unfinished]
    tauto
  have disjoint : Disjoint (events (Faulted fault steps)) (events (Unfinished fault rank steps)) := by
    apply Finset.disjoint_left.mpr
    intro seed alarm ongoing
    exact ((mem_events (Unfinished fault rank steps) seed).mp ongoing).2
      ((mem_events (Faulted fault steps) seed).mp alarm)
  rw [split, Finset.card_union_of_disjoint disjoint]

theorem unfinished_count_le_mass (fault : Nat → Ω → Prop) (rank : Nat → Ω → Nat) (steps : Nat) :
    (events (Unfinished fault rank steps)).card ≤ mass (liveRank fault rank steps) := by
  classical
  rw [← mass_indicator]
  unfold mass
  apply Finset.sum_le_sum
  intro seed _
  by_cases dead : Faulted fault steps seed
  · simp [indicator, Unfinished, liveRank, dead]
  · by_cases positive : 0 < rank steps seed
    · simpa [indicator, Unfinished, liveRank, dead, positive] using Nat.succ_le_of_lt positive
    · simp [indicator, Unfinished, liveRank, dead, positive]

def momentSteps (cap scale retain bits : Nat) : Nat :=
  blockSteps scale retain (bits + Nat.clog 2 cap)

theorem conditioned_rank_bound {H : Nat → Type*} [∀ i, Fintype (H i)]
    (observe : (i : Nat) → Ω → H i) (weight : Nat → Ω → Nat)
    (cap scale retain bits : Nat) (positive : retain < scale)
    (initial : ∀ seed, weight 0 seed ≤ cap)
    (localBound : ∀ i < momentSteps cap scale retain bits, ∀ state,
      scale * fiberMass (observe i) (weight (i + 1)) state ≤
        retain * fiberMass (observe i) (weight i) state) :
    (2 : Nat) ^ bits * mass (weight (momentSteps cap scale retain bits)) ≤ Fintype.card Ω := by
  let n := momentSteps cap scale retain bits
  have step : ∀ i < n, scale * mass (weight (i + 1)) ≤ retain * mass (weight i) :=
    fun i within => conditional_contraction (observe i) _ _ scale retain (localBound i within)
  have powered : scale ^ n * mass (weight n) ≤ retain ^ n * mass (weight 0) := by
    simpa only [Finset.prod_const, Finset.card_range] using
      iterated_contraction weight (fun _ => scale) (fun _ => retain) n step
  have initialMass : mass (weight 0) ≤ cap * Fintype.card Ω := by
    calc
      _ ≤ ∑ _ : Ω, cap := Finset.sum_le_sum (fun seed _ => initial seed)
      _ = _ := by simp [Nat.mul_comm]
  have capBits := block_allocation cap bits
  have contraction : (2 : Nat) ^ (bits + Nat.clog 2 cap) * retain ^ n ≤ scale ^ n :=
    block_power_bound scale retain _ positive
  change (2 : Nat) ^ bits * mass (weight n) ≤ Fintype.card Ω
  apply le_of_mul_le_mul_right _ (pow_pos (Nat.zero_lt_of_lt positive) _ : 0 < scale ^ n)
  calc
    _ = (2 : Nat) ^ bits * (scale ^ n * mass (weight n)) := by
      rw [Nat.mul_comm ((2 : Nat) ^ bits * mass (weight n)) (scale ^ n)]
      exact Nat.mul_left_comm _ _ _
    _ ≤ (2 : Nat) ^ bits * (retain ^ n * mass (weight 0)) := Nat.mul_le_mul_left _ powered
    _ ≤ (2 : Nat) ^ bits * (retain ^ n * (cap * Fintype.card Ω)) :=
      Nat.mul_le_mul_left _ (Nat.mul_le_mul_left _ initialMass)
    _ = ((2 : Nat) ^ bits * cap) * (retain ^ n * Fintype.card Ω) := by ac_rfl
    _ ≤ (2 : Nat) ^ (bits + Nat.clog 2 cap) * (retain ^ n * Fintype.card Ω) :=
      Nat.mul_le_mul_right _ capBits
    _ = ((2 : Nat) ^ (bits + Nat.clog 2 cap) * retain ^ n) * Fintype.card Ω := (Nat.mul_assoc ..).symm
    _ ≤ scale ^ n * Fintype.card Ω := Nat.mul_le_mul_right _ contraction
    _ = _ := Nat.mul_comm ..

theorem first_fault_bound {H : Nat → Type*} [∀ i, Fintype (H i)]
    (observe : (i : Nat) → Ω → H i) (fault : Nat → Ω → Prop) (steps bits : Nat)
    (hazard : ∀ i < steps, ∀ state,
      (2 : Nat) ^ (bits + Nat.clog 2 steps) *
        fiberMass (observe i) (indicator (FirstFault fault i)) state ≤
      fiberMass (observe i) (fun _ => 1) state) :
    (2 : Nat) ^ bits * (events (Faulted fault steps)).card ≤ Fintype.card Ω := by
  let d := (2 : Nat) ^ (bits + Nat.clog 2 steps)
  have each : ∀ i < steps, d * (events (FirstFault fault i)).card ≤ Fintype.card Ω := by
    intro i early
    have pooled := conditional_contraction (observe i) (fun _ => 1)
      (indicator (FirstFault fault i)) d 1 (fun state => by simpa only [Nat.one_mul] using hazard i early state)
    rw [mass_indicator, Nat.one_mul] at pooled
    simpa [mass] using pooled
  have combined : d * (events (Faulted fault steps)).card ≤ steps * Fintype.card Ω := by
    rw [first_fault_count, Finset.mul_sum]
    calc
      _ ≤ ∑ _ ∈ Finset.range steps, Fintype.card Ω :=
        Finset.sum_le_sum (fun i member => each i (Finset.mem_range.mp member))
      _ = _ := by simp
  have allocation : (2 : Nat) ^ bits * steps ≤ d := block_allocation steps bits
  have positive : 0 < d := pow_pos (by decide : 0 < (2 : Nat)) _
  apply le_of_mul_le_mul_right _ positive
  calc
    _ = (2 : Nat) ^ bits * (d * (events (Faulted fault steps)).card) := by
      rw [Nat.mul_comm ((2 : Nat) ^ bits * (events (Faulted fault steps)).card) d]
      exact Nat.mul_left_comm _ _ _
    _ ≤ (2 : Nat) ^ bits * (steps * Fintype.card Ω) := Nat.mul_le_mul_left _ combined
    _ = ((2 : Nat) ^ bits * steps) * Fintype.card Ω := (Nat.mul_assoc ..).symm
    _ ≤ d * Fintype.card Ω := Nat.mul_le_mul_right _ allocation
    _ = _ := Nat.mul_comm ..

theorem joint_failure_bound {H : Nat → Type*} [∀ i, Fintype (H i)]
    (observe : (i : Nat) → Ω → H i) (fault : Nat → Ω → Prop) (rank : Nat → Ω → Nat)
    (cap scale retain bits steps : Nat) (positive : retain < scale)
    (horizon : steps = momentSteps cap scale retain (bits + 1))
    (initial : ∀ seed, rank 0 seed ≤ cap)
    (localBound : ∀ i < steps, ∀ state,
      scale * fiberMass (observe i) (liveRank fault rank (i + 1)) state ≤
        retain * fiberMass (observe i) (liveRank fault rank i) state)
    (hazard : ∀ i < steps, ∀ state,
      (2 : Nat) ^ (bits + 1 + Nat.clog 2 steps) *
        fiberMass (observe i) (indicator (FirstFault fault i)) state ≤
      fiberMass (observe i) (fun _ => 1) state) :
    (2 : Nat) ^ bits * (events (Failed fault rank steps)).card ≤ Fintype.card Ω := by
  have drift : (2 : Nat) ^ (bits + 1) * mass (liveRank fault rank steps) ≤ Fintype.card Ω := by
    subst steps
    apply conditioned_rank_bound observe (liveRank fault rank) cap scale retain (bits + 1) positive
    · intro seed
      simpa [liveRank, Faulted] using initial seed
    · exact localBound
  have unfinished := (Nat.mul_le_mul_left ((2 : Nat) ^ (bits + 1))
    (unfinished_count_le_mass fault rank steps)).trans drift
  have faults := first_fault_bound observe fault steps (bits + 1) hazard
  have combined := Nat.add_le_add faults unfinished
  rw [← Nat.mul_add, ← failed_count] at combined
  apply le_of_mul_le_mul_right _ (by decide : 0 < (2 : Nat))
  calc
    _ = (2 : Nat) ^ (bits + 1) * (events (Failed fault rank steps)).card := by
      rw [Nat.pow_succ]
      ac_rfl
    _ ≤ Fintype.card Ω + Fintype.card Ω := combined
    _ = _ := by omega

end Cryptopals.FiniteConditionalMoment
