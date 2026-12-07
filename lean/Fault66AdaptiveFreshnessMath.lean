import Fault66GeneratorBudgetBridge
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! A finite counting lemma for a candidate chosen uniformly after an
adaptive history. Each proposed fault-input pair is an injective function of
the candidate scalar. Consequently one previously queried pair excludes at
most one scalar for each proposed pair. This is conditional mathematics: the
source's SHA-256 outputs are not asserted to be random here. -/
namespace Cryptopals.Fault66AdaptiveFreshnessMath

variable {K T V : Type*} [Fintype K] [DecidableEq K]
  [DecidableEq T] [DecidableEq V]

def collisions (tests : Finset T) (prior : Finset V)
    (input : T → K → V) : Finset K :=
  (Finset.univ : Finset K).filter
    (fun key => ∃ test ∈ tests, input test key ∈ prior)

omit [DecidableEq K] in
private theorem single_test_collision_card (prior : Finset V)
    (f : K → V) (injective : Function.Injective f) :
    ((Finset.univ : Finset K).filter (fun key => f key ∈ prior)).card ≤
      prior.card := by
  apply Finset.card_le_card_of_injOn f
  · intro key member
    exact (Finset.mem_filter.mp member).2
  · intro first _ second _ same
    exact injective same

omit [DecidableEq T] in
theorem collision_card_le (tests : Finset T) (prior : Finset V)
    (input : T → K → V)
    (injective : ∀ test ∈ tests, Function.Injective (input test)) :
    (collisions tests prior input).card ≤ tests.card * prior.card := by
  let bad (test : T) : Finset K :=
    (Finset.univ : Finset K).filter (fun key => input test key ∈ prior)
  have union : collisions tests prior input = tests.biUnion bad := by
    ext key
    simp [collisions, bad, Finset.mem_biUnion]
  rw [union]
  calc
    (tests.biUnion bad).card ≤ ∑ test ∈ tests, (bad test).card :=
      Finset.card_biUnion_le
    _ ≤ ∑ _test ∈ tests, prior.card := by
      apply Finset.sum_le_sum
      intro test membership
      exact single_test_collision_card prior (input test)
        (injective test membership)
    _ = tests.card * prior.card := by simp

omit [DecidableEq T] in
theorem fresh_key_exists (tests : Finset T) (prior : Finset V)
    (input : T → K → V)
    (injective : ∀ test ∈ tests, Function.Injective (input test))
    (room : tests.card * prior.card < Fintype.card K) :
    ∃ key : K, ∀ test ∈ tests, input test key ∉ prior := by
  have count := collision_card_le tests prior input injective
  have below : (collisions tests prior input).card < Fintype.card K :=
    lt_of_le_of_lt count room
  have proper : collisions tests prior input ≠ (Finset.univ : Finset K) := by
    intro same
    simp [same] at below
  have strict : collisions tests prior input ⊂ (Finset.univ : Finset K) :=
    Finset.ssubset_iff_subset_ne.mpr
      ⟨Finset.subset_univ _, proper⟩
  obtain ⟨key, outside, _⟩ :=
    Finset.ssubset_iff_exists_cons_subset.mp strict
  refine ⟨key, ?_⟩
  intro test membership member
  apply outside
  simp [collisions]
  exact ⟨test, membership, member⟩

end Cryptopals.Fault66AdaptiveFreshnessMath
