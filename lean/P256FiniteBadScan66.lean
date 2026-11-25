import P256LocalBadCauses66
import Mathlib.Algebra.BigOperators.Group.Finset.Basic

set_option autoImplicit false

namespace Cryptopals.P256FiniteBadScan66

open P256SignedCandidateScan P256SignedScanPrefix P256SignedFailureEvents
  P256SignedRecovery P256LocalBadCauses66

variable {Ω S : Type*} [Fintype Ω]

noncomputable def badScanEvent (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual : Int)
    (budget : Nat) : Finset Ω := by
  classical
  exact Finset.univ.filter fun sample =>
    BadScan (next sample) budget (state sample) candidates actual

noncomputable def rejectEvent (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual : Int)
    (index : Nat) : Finset Ω := by
  classical
  exact Finset.univ.filter fun sample =>
    rejectsAt (next sample) (state sample) candidates actual index

noncomputable def rivalEvent (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual : Int)
    (budget : Nat) (slot : Fin candidates.length) : Finset Ω := by
  classical
  exact Finset.univ.filter fun sample =>
    candidates[slot.val] ≠ actual ∧
      survives (next sample) (state sample) candidates actual
        candidates[slot.val] budget

noncomputable def localBadEvent (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator actual : Int)
    (rest : List Int) : Finset Ω := by
  classical
  exact Finset.univ.filter fun sample =>
    ¬ LocalGood order budget (source sample) (state sample)
      known accumulator actual rest

variable [DecidableEq Ω]

/-- A bad finite scan is covered by an actual true-label rejection or an
unresolved rival. The source may choose every observation adaptively. -/
theorem bad_scan_covered (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual : Int)
    (budget : Nat) (included : actual ∈ candidates) :
    badScanEvent next state candidates actual budget ⊆
      (Finset.range budget).biUnion
        (rejectEvent next state candidates actual) ∪
      (Finset.univ : Finset (Fin candidates.length)).biUnion
        (rivalEvent next state candidates actual budget) := by
  classical
  intro sample bad
  have badHere : BadScan (next sample) budget (state sample)
      candidates actual := by
    simpa only [badScanEvent, Finset.mem_filter, Finset.mem_univ,
      true_and] using bad
  rcases (bad_scan_has_call_or_rival (next sample) budget
    (state sample) candidates actual included).1 badHere with
    ⟨index, within, rejected⟩ | ⟨rival, member, different, remaining⟩
  · apply Finset.mem_union.mpr
    apply Or.inl
    apply Finset.mem_biUnion.mpr
    exact ⟨index, Finset.mem_range.mpr within,
      by simpa only [rejectEvent, Finset.mem_filter, Finset.mem_univ,
        true_and] using rejected⟩
  · obtain ⟨slot, slotBound, equal⟩ := List.mem_iff_getElem.mp member
    apply Finset.mem_union.mpr
    apply Or.inr
    apply Finset.mem_biUnion.mpr
    refine ⟨⟨slot, slotBound⟩, Finset.mem_univ _, ?_⟩
    simp only [rivalEvent, Finset.mem_filter, Finset.mem_univ,
      true_and, equal]
    exact ⟨different, remaining⟩

/-- Exact per-call and per-rival finite-source allocations bound the whole
bad scan. No independence or stationary-state assumption is used. -/
theorem bad_scan_count (next : Ω → S → Observation × S)
    (state : Ω → S) (candidates : List Int) (actual : Int)
    (budget : Nat) (included : actual ∈ candidates)
    (callAllocation : Nat → Nat)
    (rivalAllocation : Fin candidates.length → Nat)
    (eachCall : ∀ index < budget,
      (rejectEvent next state candidates actual index).card * 2 ^ 256 ≤
        callAllocation index * Fintype.card Ω)
    (eachRival : ∀ slot : Fin candidates.length,
      (rivalEvent next state candidates actual budget slot).card * 2 ^ 256 ≤
        rivalAllocation slot * Fintype.card Ω) :
    (badScanEvent next state candidates actual budget).card * 2 ^ 256 ≤
      ((∑ index ∈ Finset.range budget, callAllocation index) +
        ∑ slot : Fin candidates.length, rivalAllocation slot) *
          Fintype.card Ω := by
  classical
  let calls : Finset Ω := (Finset.range budget).biUnion
    (rejectEvent next state candidates actual)
  let rivals : Finset Ω :=
    (Finset.univ : Finset (Fin candidates.length)).biUnion
      (rivalEvent next state candidates actual budget)
  have covered : badScanEvent next state candidates actual budget ⊆
      calls ∪ rivals := bad_scan_covered next state candidates actual
        budget included
  have callsBound : calls.card ≤
      ∑ index ∈ Finset.range budget,
        (rejectEvent next state candidates actual index).card :=
    Finset.card_biUnion_le
  have rivalsBound : rivals.card ≤
      ∑ slot : Fin candidates.length,
        (rivalEvent next state candidates actual budget slot).card :=
    Finset.card_biUnion_le
  have countBound : (badScanEvent next state candidates actual budget).card ≤
      (∑ index ∈ Finset.range budget,
        (rejectEvent next state candidates actual index).card) +
      ∑ slot : Fin candidates.length,
        (rivalEvent next state candidates actual budget slot).card := by
    calc
      _ ≤ (calls ∪ rivals).card := Finset.card_le_card covered
      _ ≤ calls.card + rivals.card := Finset.card_union_le _ _
      _ ≤ _ := Nat.add_le_add callsBound rivalsBound
  calc
    _ ≤ ((∑ index ∈ Finset.range budget,
          (rejectEvent next state candidates actual index).card) +
        ∑ slot : Fin candidates.length,
          (rivalEvent next state candidates actual budget slot).card) *
          2 ^ 256 := Nat.mul_le_mul_right _ countBound
    _ = (∑ index ∈ Finset.range budget,
          (rejectEvent next state candidates actual index).card * 2 ^ 256) +
        ∑ slot : Fin candidates.length,
          (rivalEvent next state candidates actual budget slot).card * 2 ^ 256 := by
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

/- For a nonfinal stage, the actual local-bad event is the bad-scan event
on the same source and reached state. -/
omit [DecidableEq Ω] in
theorem nonfinal_local_bad_eq_scan (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator actual : Int) (rest : List Int)
    (nonfinal : rest ≠ [])
    (included : actual ∈ stageCandidates order known accumulator) :
    localBadEvent order budget source state known accumulator actual rest =
      badScanEvent (fun sample current => source sample current known)
        state (stageCandidates order known accumulator) actual budget := by
  classical
  ext sample
  simp only [localBadEvent, badScanEvent, Finset.mem_filter,
    Finset.mem_univ, true_and]
  exact local_bad_iff_bad_scan order budget (source sample) (state sample)
    known accumulator actual rest nonfinal included

/-- Source-dependent per-call and per-rival counts bound nonfinal local
failure with the same finite allocation. -/
theorem nonfinal_local_bad_count (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator actual : Int) (rest : List Int)
    (nonfinal : rest ≠ [])
    (included : actual ∈ stageCandidates order known accumulator)
    (callAllocation : Nat → Nat)
    (rivalAllocation : Fin (stageCandidates order known accumulator).length → Nat)
    (eachCall : ∀ index < budget,
      (rejectEvent (fun sample current => source sample current known)
        state (stageCandidates order known accumulator) actual index).card *
          2 ^ 256 ≤ callAllocation index * Fintype.card Ω)
    (eachRival : ∀ slot : Fin (stageCandidates order known accumulator).length,
      (rivalEvent (fun sample current => source sample current known)
        state (stageCandidates order known accumulator) actual budget slot).card *
          2 ^ 256 ≤ rivalAllocation slot * Fintype.card Ω) :
    (localBadEvent order budget source state known accumulator actual rest).card *
      2 ^ 256 ≤
      ((∑ index ∈ Finset.range budget, callAllocation index) +
        ∑ slot : Fin (stageCandidates order known accumulator).length,
          rivalAllocation slot) * Fintype.card Ω := by
  rw [nonfinal_local_bad_eq_scan order budget source state known
    accumulator actual rest nonfinal included]
  exact bad_scan_count
    (fun sample current => source sample current known) state
    (stageCandidates order known accumulator) actual budget included
    callAllocation rivalAllocation eachCall eachRival

/-- At the final stage, only true-label rejection events enter the finite
count; no rival allocation is charged. -/
theorem final_local_bad_count (order budget : Nat)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (known : List Int) (accumulator actual : Int)
    (included : actual ∈ stageCandidates order known accumulator)
    (callAllocation : Nat → Nat)
    (eachCall : ∀ index < budget,
      (rejectEvent (fun sample current => source sample current known)
        state (stageCandidates order known accumulator) actual index).card *
          2 ^ 256 ≤ callAllocation index * Fintype.card Ω) :
    (localBadEvent order budget source state known accumulator actual []).card *
      2 ^ 256 ≤
      (∑ index ∈ Finset.range budget, callAllocation index) *
        Fintype.card Ω := by
  classical
  let next : Ω → S → Observation × S :=
    fun sample current => source sample current known
  let candidates := stageCandidates order known accumulator
  have covered : localBadEvent order budget source state known
      accumulator actual [] ⊆
      (Finset.range budget).biUnion (rejectEvent next state candidates actual) := by
    intro sample bad
    have badHere : ¬ LocalGood order budget (source sample) (state sample)
        known accumulator actual [] := by
      simpa only [localBadEvent, Finset.mem_filter, Finset.mem_univ,
        true_and] using bad
    obtain ⟨index, within, rejected⟩ :=
      (final_local_bad_causes order budget (source sample) (state sample)
        known accumulator actual included).mp badHere
    apply Finset.mem_biUnion.mpr
    exact ⟨index, Finset.mem_range.mpr within,
      by simpa only [rejectEvent, Finset.mem_filter, Finset.mem_univ,
        true_and] using rejected⟩
  have countBound : (localBadEvent order budget source state known
      accumulator actual []).card ≤
      ∑ index ∈ Finset.range budget,
        (rejectEvent next state candidates actual index).card :=
    (Finset.card_le_card covered).trans Finset.card_biUnion_le
  calc
    _ ≤ (∑ index ∈ Finset.range budget,
        (rejectEvent next state candidates actual index).card) * 2 ^ 256 :=
      Nat.mul_le_mul_right _ countBound
    _ = ∑ index ∈ Finset.range budget,
        (rejectEvent next state candidates actual index).card * 2 ^ 256 := by
      rw [Finset.sum_mul]
    _ ≤ ∑ index ∈ Finset.range budget,
        callAllocation index * Fintype.card Ω := by
      apply Finset.sum_le_sum
      intro index member
      exact eachCall index (Finset.mem_range.mp member)
    _ = (∑ index ∈ Finset.range budget, callAllocation index) *
        Fintype.card Ω := by
      rw [Finset.sum_mul]

end Cryptopals.P256FiniteBadScan66
