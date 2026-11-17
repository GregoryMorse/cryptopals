import TwistPlan60
import TwistManualPredicate60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistPointSource60
open TwistParameters60 TwistPlan60

/-- Both individual and combined-order sources start at the same public
cursor. Neither a successful coordinate nor a projected point is an input. -/
def test (count order : Nat) (factors : List Nat) (cursor : Nat) : Option Nat :=
  let input := cursor % field
  if TwistManualPredicate60.accepted count order factors input then
    some (TwistManualPredicate60.projected count order input) else none

def select (count order : Nat) (factors : List Nat) : Option (Nat × Nat) × Nat :=
  CoordinateSourceScan.scan (test count order factors) field coordinateStart

theorem scan_within {α : Type} (test : Nat → Option α) (fuel start offset : Nat)
    (value : α) (before : offset < fuel) (hit : test (start + offset) = some value) :
    ∃ result, (CoordinateSourceScan.scan test fuel start).1 = some result ∧
      (CoordinateSourceScan.scan test fuel start).2 ≤ offset + 1 := by
  cases returned : (CoordinateSourceScan.scan test fuel start).1 with
  | none =>
      have miss := (CoordinateSourceScan.none_iff test fuel start).mp returned offset before
      rw [hit] at miss
      cases miss
  | some result =>
      obtain ⟨chosen, _, _, _, count, earlier⟩ :=
        CoordinateSourceScan.success_details test fuel start result.1 result.2 returned
      have first : chosen ≤ offset := by
        by_contra later
        have miss := earlier offset (by omega)
        rw [hit] at miss
        cases miss
      exact ⟨result, rfl, by omega⟩

theorem accepted_witness (count order : Nat) (factors : List Nat) (offset : Nat)
    (before : offset < field)
    (hit : TwistManualPredicate60.accepted count order factors
      ((coordinateStart + offset) % field) = true) :
    ∃ result, (select count order factors).1 = some result ∧
      (select count order factors).2 ≤ offset + 1 := by
  apply scan_within _ field coordinateStart offset
    (TwistManualPredicate60.projected count order ((coordinateStart + offset) % field)) before
  simp only [test, hit, ↓reduceIte]

theorem prime_witnesses : ∀ order ∈ orders referenceCount,
    TwistManualPredicate60.accepted referenceCount order [order] 6 = true := by
  intro order member
  change TwistManualPredicate60.accepted 233970423115425145549737651362517029924 order [order] 6 = true
  rw [TwistManualPredicate60.accepted_eq]
  rw [reference_orders] at member
  simp only [List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals apply ConcreteChallenge60HostPredicate.prime_probe_accepts _ (by decide +kernel)
  · exact ConcreteChallenge60TwistSearch.probe11
  · exact ConcreteChallenge60TwistSearch.probe107
  · exact ConcreteChallenge60TwistSearch.probe197
  · exact ConcreteChallenge60TwistSearch.probe1621
  · exact ConcreteChallenge60TwistSearch.probe105143
  · exact ConcreteChallenge60TwistSearch.probe405373
  · exact ConcreteChallenge60TwistSearch.probe2323367

theorem prime_sources : ∀ order ∈ orders referenceCount,
    ∃ result, (select referenceCount order [order]).1 = some result ∧
      (select referenceCount order [order]).2 ≤ 5 := by
  intro order member
  exact accepted_witness referenceCount order [order] 4 (by decide +kernel)
    (by simpa only [coordinateStart, field, Nat.reduceAdd, Nat.reduceMod] using prime_witnesses order member)

theorem combined_witness :
    TwistManualPredicate60.accepted referenceCount (modulus referenceCount) (orders referenceCount) 1000 = true := by
  change TwistManualPredicate60.accepted 233970423115425145549737651362517029924
    (modulus referenceCount) (orders referenceCount) 1000 = true
  rw [TwistManualPredicate60.accepted_eq, reference_modulus]
  apply ConcreteChallenge60HostPredicate.combined_probe_accepts
  intro prime member
  exact ⟨selected_primes prime member, by
    change prime ∣ 37220200115549684379403037
    rw [← reference_modulus]
    exact (exact_prime_divisors prime (selected_primes prime member)).mpr member⟩

theorem combined_source :
    ∃ result, (select referenceCount (modulus referenceCount) (orders referenceCount)).1 = some result ∧
      (select referenceCount (modulus referenceCount) (orders referenceCount)).2 ≤ 999 := by
  exact accepted_witness referenceCount (modulus referenceCount) (orders referenceCount) 998
    (by decide +kernel)
    (by simpa only [coordinateStart, field, Nat.reduceAdd, Nat.reduceMod] using combined_witness)

theorem source_work (count order : Nat) (factors : List Nat) :
    (select count order factors).2 ≤ field :=
  CoordinateSourceScan.scan_count_le _ _ _

theorem returned_admitted (count order : Nat) (factors : List Nat) (point next : Nat)
    (returned : (select count order factors).1 = some (point,next)) :
    ∃ input < field, TwistManualPredicate60.accepted count order factors input = true ∧
      point = TwistManualPredicate60.projected count order input := by
  obtain ⟨offset, _, accepted, _⟩ := CoordinateSourceScan.success_details
    (test count order factors) field coordinateStart point next returned
  refine ⟨(coordinateStart + offset) % field, Nat.mod_lt _ field_positive, ?_⟩
  simp only [test] at accepted
  split at accepted
  next yes => exact ⟨yes, (Option.some.inj accepted).symm⟩
  next no => cases accepted

end Cryptopals.TwistPointSource60
