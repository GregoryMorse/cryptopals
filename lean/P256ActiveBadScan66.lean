import P256FiniteBadScan66

set_option autoImplicit false

namespace Cryptopals.P256ActiveBadScan66

open P256SignedCandidateScan P256SignedScanPrefix
  P256SignedRecovery P256SignedFailureEvents
  P256FiniteBadScan66 P256LocalBadCauses66

variable {Ω S : Type*} [Fintype Ω] [DecidableEq Ω]

/-- The bad scan on a reached active source set is covered by rejection and
rival-survival events on that same active set. -/
theorem active_bad_scan_covered (active : Finset Ω)
    (next : Ω → S → Observation × S) (state : Ω → S)
    (candidates : List Int) (actual : Int) (budget : Nat)
    (included : actual ∈ candidates) :
    active ∩ badScanEvent next state candidates actual budget ⊆
      (Finset.range budget).biUnion (fun index =>
        active ∩ rejectEvent next state candidates actual index) ∪
      (Finset.univ : Finset (Fin candidates.length)).biUnion (fun slot =>
        active ∩ rivalEvent next state candidates actual budget slot) := by
  classical
  intro sample member
  obtain ⟨reached, bad⟩ := Finset.mem_inter.mp member
  have covered := bad_scan_covered next state candidates actual budget
    included bad
  rcases Finset.mem_union.mp covered with call | rival
  · obtain ⟨index, within, rejected⟩ := Finset.mem_biUnion.mp call
    apply Finset.mem_union.mpr
    apply Or.inl
    apply Finset.mem_biUnion.mpr
    exact ⟨index, within, Finset.mem_inter.mpr ⟨reached, rejected⟩⟩
  · obtain ⟨slot, within, remaining⟩ := Finset.mem_biUnion.mp rival
    apply Finset.mem_union.mpr
    apply Or.inr
    apply Finset.mem_biUnion.mpr
    exact ⟨slot, within, Finset.mem_inter.mpr ⟨reached, remaining⟩⟩

/-- Conditional finite-source count bound. Each premise is a joint event
with the reached active set; no fresh-source or independence assumption is
hidden in the theorem. -/
theorem active_bad_scan_count (active : Finset Ω)
    (next : Ω → S → Observation × S) (state : Ω → S)
    (candidates : List Int) (actual : Int) (budget : Nat)
    (included : actual ∈ candidates)
    (callAllocation : Nat → Nat)
    (rivalAllocation : Fin candidates.length → Nat)
    (eachCall : ∀ index < budget,
      (active ∩ rejectEvent next state candidates actual index).card *
        2 ^ 256 ≤ callAllocation index * Fintype.card Ω)
    (eachRival : ∀ slot : Fin candidates.length,
      (active ∩ rivalEvent next state candidates actual budget slot).card *
        2 ^ 256 ≤ rivalAllocation slot * Fintype.card Ω) :
    (active ∩ badScanEvent next state candidates actual budget).card *
      2 ^ 256 ≤
      ((∑ index ∈ Finset.range budget, callAllocation index) +
        ∑ slot : Fin candidates.length, rivalAllocation slot) *
          Fintype.card Ω := by
  classical
  let calls : Finset Ω := (Finset.range budget).biUnion (fun index =>
    active ∩ rejectEvent next state candidates actual index)
  let rivals : Finset Ω :=
    (Finset.univ : Finset (Fin candidates.length)).biUnion (fun slot =>
      active ∩ rivalEvent next state candidates actual budget slot)
  have covered : active ∩ badScanEvent next state candidates actual budget ⊆
      calls ∪ rivals := active_bad_scan_covered active next state
        candidates actual budget included
  have callsBound : calls.card ≤
      ∑ index ∈ Finset.range budget,
        (active ∩ rejectEvent next state candidates actual index).card :=
    Finset.card_biUnion_le
  have rivalsBound : rivals.card ≤
      ∑ slot : Fin candidates.length,
        (active ∩ rivalEvent next state candidates actual budget slot).card :=
    Finset.card_biUnion_le
  have countBound :
      (active ∩ badScanEvent next state candidates actual budget).card ≤
      (∑ index ∈ Finset.range budget,
        (active ∩ rejectEvent next state candidates actual index).card) +
      ∑ slot : Fin candidates.length,
        (active ∩ rivalEvent next state candidates actual budget slot).card := by
    calc
      _ ≤ (calls ∪ rivals).card := Finset.card_le_card covered
      _ ≤ calls.card + rivals.card := Finset.card_union_le _ _
      _ ≤ _ := Nat.add_le_add callsBound rivalsBound
  calc
    _ ≤ ((∑ index ∈ Finset.range budget,
          (active ∩ rejectEvent next state candidates actual index).card) +
        ∑ slot : Fin candidates.length,
          (active ∩ rivalEvent next state candidates actual budget slot).card) *
          2 ^ 256 := Nat.mul_le_mul_right _ countBound
    _ = (∑ index ∈ Finset.range budget,
          (active ∩ rejectEvent next state candidates actual index).card * 2 ^ 256) +
        ∑ slot : Fin candidates.length,
          (active ∩ rivalEvent next state candidates actual budget slot).card * 2 ^ 256 := by
      simp only [Nat.add_mul, Finset.sum_mul]
    _ ≤ (∑ index ∈ Finset.range budget,
          callAllocation index * Fintype.card Ω) +
        ∑ slot : Fin candidates.length,
          rivalAllocation slot * Fintype.card Ω := by
      apply Nat.add_le_add
      · apply Finset.sum_le_sum
        intro index member
        exact eachCall index (Finset.mem_range.mp member)
      · apply Finset.sum_le_sum
        intro slot _
        exact eachRival slot
    _ = ((∑ index ∈ Finset.range budget, callAllocation index) +
        ∑ slot : Fin candidates.length, rivalAllocation slot) *
          Fintype.card Ω := by
      simp only [Nat.add_mul, Finset.sum_mul]

/-- The reached active set carries the same conditional call/rival bound for
the actual nonfinal local-good predicate. -/
theorem active_nonfinal_local_bad_count (active : Finset Ω)
    (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator actual : Int) (rest : List Int)
    (nonfinal : rest ≠ [])
    (included : actual ∈ stageCandidates order known accumulator)
    (callAllocation : Nat → Nat)
    (rivalAllocation : Fin (stageCandidates order known accumulator).length → Nat)
    (eachCall : ∀ index < budget,
      (active ∩ rejectEvent (fun sample current => source sample current known)
        state (stageCandidates order known accumulator) actual index).card *
          2 ^ 256 ≤ callAllocation index * Fintype.card Ω)
    (eachRival : ∀ slot : Fin (stageCandidates order known accumulator).length,
      (active ∩ rivalEvent (fun sample current => source sample current known)
        state (stageCandidates order known accumulator) actual budget slot).card *
          2 ^ 256 ≤ rivalAllocation slot * Fintype.card Ω) :
    (active ∩ localBadEvent order budget source state known accumulator
      actual rest).card * 2 ^ 256 ≤
      ((∑ index ∈ Finset.range budget, callAllocation index) +
        ∑ slot : Fin (stageCandidates order known accumulator).length,
          rivalAllocation slot) * Fintype.card Ω := by
  rw [nonfinal_local_bad_eq_scan order budget source state known
    accumulator actual rest nonfinal included]
  exact active_bad_scan_count active
    (fun sample current => source sample current known) state
    (stageCandidates order known accumulator) actual budget included
    callAllocation rivalAllocation eachCall eachRival

/-- Final-stage local failure on the reached active set is covered only by
true-label rejection events. -/
theorem active_final_local_bad_covered (active : Finset Ω)
    (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator actual : Int)
    (included : actual ∈ stageCandidates order known accumulator) :
    active ∩ localBadEvent order budget source state known accumulator
      actual [] ⊆
      (Finset.range budget).biUnion (fun index =>
        active ∩ rejectEvent
          (fun sample current => source sample current known) state
          (stageCandidates order known accumulator) actual index) := by
  classical
  intro sample member
  obtain ⟨reached, bad⟩ := Finset.mem_inter.mp member
  have badHere : ¬ LocalGood order budget (source sample) (state sample)
      known accumulator actual [] := by
    simpa only [localBadEvent, Finset.mem_filter, Finset.mem_univ,
      true_and] using bad
  obtain ⟨index, within, rejected⟩ :=
    (final_local_bad_causes order budget (source sample) (state sample)
      known accumulator actual included).mp badHere
  apply Finset.mem_biUnion.mpr
  refine ⟨index, Finset.mem_range.mpr within, ?_⟩
  apply Finset.mem_inter.mpr
  refine ⟨reached, ?_⟩
  simpa only [rejectEvent, Finset.mem_filter, Finset.mem_univ,
    true_and] using rejected

/-- The final-stage conditional allocation charges only reached true-label
rejection events, with no rival or independence premise. -/
theorem active_final_local_bad_count (active : Finset Ω)
    (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator actual : Int)
    (included : actual ∈ stageCandidates order known accumulator)
    (callAllocation : Nat → Nat)
    (eachCall : ∀ index < budget,
      (active ∩ rejectEvent (fun sample current => source sample current known)
        state (stageCandidates order known accumulator) actual index).card *
          2 ^ 256 ≤ callAllocation index * Fintype.card Ω) :
    (active ∩ localBadEvent order budget source state known accumulator
      actual []).card * 2 ^ 256 ≤
      (∑ index ∈ Finset.range budget, callAllocation index) *
        Fintype.card Ω := by
  classical
  let next : Ω → S → Observation × S :=
    fun sample current => source sample current known
  let candidates := stageCandidates order known accumulator
  have covered : active ∩ localBadEvent order budget source state known
      accumulator actual [] ⊆
      (Finset.range budget).biUnion (fun index =>
        active ∩ rejectEvent next state candidates actual index) :=
    active_final_local_bad_covered active order budget source state
      known accumulator actual included
  have countBound : (active ∩ localBadEvent order budget source state known
      accumulator actual []).card ≤
      ∑ index ∈ Finset.range budget,
        (active ∩ rejectEvent next state candidates actual index).card :=
    (Finset.card_le_card covered).trans Finset.card_biUnion_le
  calc
    _ ≤ (∑ index ∈ Finset.range budget,
        (active ∩ rejectEvent next state candidates actual index).card) *
          2 ^ 256 := Nat.mul_le_mul_right _ countBound
    _ = ∑ index ∈ Finset.range budget,
        (active ∩ rejectEvent next state candidates actual index).card *
          2 ^ 256 := by
      rw [Finset.sum_mul]
    _ ≤ ∑ index ∈ Finset.range budget,
        callAllocation index * Fintype.card Ω := by
      apply Finset.sum_le_sum
      intro index member
      exact eachCall index (Finset.mem_range.mp member)
    _ = (∑ index ∈ Finset.range budget, callAllocation index) *
        Fintype.card Ω := by
      rw [Finset.sum_mul]

end Cryptopals.P256ActiveBadScan66
