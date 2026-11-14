import SchoofClassicalSelectorWork
import SchoofClassicalSelectorCounters
import SchoofOddSelectorPublic

set_option autoImplicit false
set_option Elab.async false

/-! Original-input completion, search/test counts and emitted/tested
prime envelopes for the leading-two selector. The unused final candidate
is bounded separately from emitted primes. No prime stream is an input. -/
namespace Cryptopals.SchoofClassicalSelectorPublic

open SchoofClassicalSelectorProgram SchoofClassicalSelectorDomain SchoofClassicalSelectorMeaning
open SchoofClassicalSelectorCounters
open SchoofOddSelectorPublic (genericCutoff curveCutoff)

structure Completed (csharp : Bool) (field target cutoff : Nat) (values : List Nat) : Prop where
  meaning : Meaning field target cutoff 2 1 (allowance target) (compute csharp field target) values
  trace : TraceFacts field cutoff 2 (compute csharp field target)
  cost : (compute csharp field target).work ≤ SchoofClassicalSelectorWork.budget csharp field target cutoff
  tested : ∀ previous ∈ (compute csharp field target).visited,
    ∀ candidate ∈ SchoofSelectorSearchBounds.rawCandidates csharp (previous : Int), candidate ≤ 2*cutoff

theorem complete (csharp : Bool) (field target cutoff : Nat) (valid : 3 ≤ field) (large : 2 ≤ cutoff)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 2*cutoff ≤ 2147483647) :
    ∃ values, Completed csharp field target cutoff values := by
  obtain ⟨values, meaning⟩ := SchoofClassicalSelectorMeaning.compute_complete csharp field target cutoff valid large wide room
  have trace := loop_facts csharp field target cutoff (allowance target) 2 1 0 (initial field target cutoff large) wide room
  refine ⟨values, meaning, trace, SchoofClassicalSelectorWork.complete_cost csharp field target cutoff large wide room, ?_⟩
  intro previous member candidate tested
  have actual := trace.primes previous member
  have within := meaning.bounded previous member
  obtain ⟨next, returned, _, _, upper, _⟩ := SchoofNextPrimeMeaning.compute_completes csharp (previous : Int)
    (by have two := actual.two_le; omega)
    (fun host => by have fits := room host; simp only [Int.toNat_natCast]; omega)
  simp only [Int.toNat_natCast] at upper
  have below := (SchoofSelectorSearchBounds.raw_interval csharp (previous : Int) next candidate returned).mp tested
  omega

theorem generic_complete (csharp : Bool) (field target : Nat) (valid : 3 ≤ field)
    (room : csharp = true → 2*genericCutoff field target ≤ 2147483647) :
    ∃ values, Completed csharp field target (genericCutoff field target) values := by
  have threshold := SchoofPrimeProductBound.threshold (max field (target+1))
  exact complete csharp field target (genericCutoff field target) valid (by unfold genericCutoff; omega)
    (SchoofPrimeProductBound.generic_stopping_target field target valid) room

theorem curve_complete (csharp : Bool) (field target : Nat) (valid : 3 ≤ field) (within : target ≤ 4*field)
    (room : csharp = true → 2*curveCutoff field ≤ 2147483647) :
    ∃ values, Completed csharp field target (curveCutoff field) values := by
  have threshold := SchoofPrimeProductBound.threshold field
  have product := SchoofPrimeProductBound.product_wide field valid
  exact complete csharp field target (curveCutoff field) valid (by unfold curveCutoff; omega)
    (by unfold curveCutoff; omega) room

theorem curve_complete_bits (csharp : Bool) (field target : Nat) (valid : 3 ≤ field) (within : target ≤ 4*field)
    (bits : csharp = true → field.size ≤ 33550335) :
    ∃ values, Completed csharp field target (curveCutoff field) values :=
  curve_complete csharp field target valid within (fun host => by
    have fits := SchoofPrimeProductBound.int32_search_domain field (bits host)
    unfold curveCutoff
    omega)

theorem searches_bound (csharp : Bool) (field target cutoff : Nat) (values : List Nat)
    (completed : Completed csharp field target cutoff values) :
    (compute csharp field target).visited.length ≤ values.length+1 := by
  have visits := completed.meaning.visits
  have appended := completed.meaning.appended
  have skipped := completed.trace.skipped
  have possible : remaining field 2 ≤ 1 := by unfold remaining; split <;> decide
  omega

theorem tested_bound (csharp : Bool) (field target cutoff : Nat) (values : List Nat)
    (completed : Completed csharp field target cutoff values) :
    (compute csharp field target).tested ≤ cutoff*allowance target :=
  completed.trace.tested.trans (Nat.mul_le_mul_left _ completed.meaning.length)

theorem selected_bounded (csharp : Bool) (field target cutoff : Nat) (values : List Nat)
    (completed : Completed csharp field target cutoff values) : ∀ prime ∈ values, prime ≤ cutoff := by
  intro prime member
  rw [← completed.meaning.filtered] at member
  exact completed.meaning.bounded prime (List.mem_filter.mp member).1

theorem selected_increasing (csharp : Bool) (field target cutoff : Nat) (values : List Nat)
    (completed : Completed csharp field target cutoff values) : values.Pairwise (· < ·) :=
  valid_increasing field 2 1 values completed.meaning.valid

theorem selected_unique (csharp : Bool) (field target cutoff : Nat) (values : List Nat)
    (completed : Completed csharp field target cutoff values) : values.Nodup :=
  (selected_increasing csharp field target cutoff values completed).imp (fun less => Nat.ne_of_lt less)

end Cryptopals.SchoofClassicalSelectorPublic
