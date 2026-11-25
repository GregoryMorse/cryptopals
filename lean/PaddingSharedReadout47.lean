import PaddingSharedObserved47

set_option autoImplicit false

namespace Cryptopals.PaddingSharedReadout47

open UniformBelowProduct PaddingIntervals PaddingUniformBudget
open PaddingSharedSamplerTail47 PaddingSharedObserved47
open PaddingSharedCandidate47 PaddingCandidateBudget47

variable {population : Nat}

/-- Filter candidates by agreement with the honest oracle response at every
successful three-word block. Exhausted blocks are ignored. -/
noncomputable def retainedCandidates (truth : Fin population) (b : Int)
    (space trials : Nat) (candidates : Finset (Fin population))
    (words : SharedBlocks space trials) : Finset (Fin population) := by
  classical
  exact candidates.filter (fun rival =>
    ∀ index (value : Fin population),
      outputs population space 3 (2 * trials) words index = some value.val →
        (PrefixAccepted ((truth.val : Int) * ((value.val : Int) + 1))
          (population : Int) b ↔
         PrefixAccepted ((rival.val : Int) * ((value.val : Int) + 1))
          (population : Int) b))

theorem true_candidate_retained (truth : Fin population) (b : Int)
    (space trials : Nat) (candidates : Finset (Fin population))
    (words : SharedBlocks space trials) (member : truth ∈ candidates) :
    truth ∈ retainedCandidates truth b space trials candidates words := by
  classical
  apply Finset.mem_filter.mpr
  refine ⟨member, ?_⟩
  intro _index _value _sample
  exact Iff.rfl

/-- A candidate retained by oracle agreement cannot have seen a value in the
true-accepted/rival-rejected separating set. -/
theorem retained_candidate_avoids_good (truth rival : Fin population)
    (b : Int) (space trials : Nat)
    (candidates : Finset (Fin population))
    (words : SharedBlocks space trials)
    (retained : rival ∈ retainedCandidates truth b space trials candidates words) :
    words ∈ observedRivalEvent population space trials
      (goodQueries (truth.val : Int) (rival.val : Int) b population) := by
  classical
  have agrees := (Finset.mem_filter.mp retained).2
  apply Finset.mem_filter.mpr
  refine ⟨Finset.mem_univ _, ?_⟩
  intro index value outputEq goodMember
  have separated := (Finset.mem_filter.mp goodMember).2
  exact separated.2 ((agrees index value outputEq).mp separated.1)

/-- Outside the precisely counted failure event, the finite readout keeps
the true candidate and removes every other candidate. -/
theorem retained_candidates_singleton (truth : Fin population) (b : Int)
    (space trials : Nat) (candidates : Finset (Fin population))
    (words : SharedBlocks space trials) (truthMember : truth ∈ candidates)
    (goodSource : words ∉ observedFailure population space trials
      (rivals population (truth.val : Int) candidates)
      (fun rival => goodQueries (truth.val : Int) (rival.val : Int) b population)) :
    retainedCandidates truth b space trials candidates words = {truth} := by
  classical
  ext rival
  constructor
  · intro retained
    by_cases same : rival = truth
    · exact Finset.mem_singleton.mpr same
    · have inCandidates := (Finset.mem_filter.mp retained).1
      have different : (rival.val : Int) ≠ (truth.val : Int) := by
        intro valueEq
        apply same
        exact Fin.ext (by omega)
      have inRivals : rival ∈ rivals population (truth.val : Int) candidates :=
        Finset.mem_filter.mpr ⟨inCandidates, different⟩
      have avoids := retained_candidate_avoids_good truth rival b space trials
        candidates words retained
      have failed : words ∈ observedFailure population space trials
          (rivals population (truth.val : Int) candidates)
          (fun other => goodQueries (truth.val : Int) (other.val : Int) b population) := by
        apply Finset.mem_union.mpr
        right
        exact Finset.mem_biUnion.mpr ⟨rival, inRivals, avoids⟩
      exact False.elim (goodSource failed)
  · intro member
    have same := Finset.mem_singleton.mp member
    subst rival
    exact true_candidate_retained truth b space trials candidates words truthMember

noncomputable def incorrectReadout (truth : Fin population) (b : Int)
    (space trials : Nat) (candidates : Finset (Fin population)) :
    Finset (SharedBlocks space trials) := by
  classical
  exact Finset.univ.filter (fun words =>
    retainedCandidates truth b space trials candidates words ≠ {truth})

theorem incorrect_readout_subset_observed (truth : Fin population) (b : Int)
    (space trials : Nat) (candidates : Finset (Fin population))
    (truthMember : truth ∈ candidates) :
    incorrectReadout truth b space trials candidates ⊆
      observedFailure population space trials
        (rivals population (truth.val : Int) candidates)
        (fun rival => goodQueries (truth.val : Int) (rival.val : Int) b population) := by
  classical
  intro words incorrect
  by_contra goodSource
  exact (Finset.mem_filter.mp incorrect).2
    (retained_candidates_singleton truth b space trials candidates words
      truthMember goodSource)

/-- The deterministic all-block honest-oracle readout has a finite-source
failure fraction at most 2^-128, including sampler exhaustion. -/
theorem incorrect_readout_budget (truth : Fin population) (inverse b : Int)
    (space : Nat) (candidates : Finset (Fin population))
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (inverseLaw : ((truth.val : Int) * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (positive : 0 < population) (truthMember : truth ∈ candidates) :
    (incorrectReadout truth b space (candidateTrials candidates.card)
      candidates).card * 2 ^ 128 ≤
        Fintype.card (SharedBlocks space (candidateTrials candidates.card)) := by
  have covered := incorrect_readout_subset_observed truth b space
    (candidateTrials candidates.card) candidates truthMember
  have canonical : 0 ≤ (truth.val : Int) ∧
      (truth.val : Int) < (population : Int) := by
    constructor
    · omega
    · have below := truth.isLt
      omega
  exact (Nat.mul_le_mul_right _ (Finset.card_le_card covered)).trans
    (candidate_observed_failure_budget (truth.val : Int) inverse b population
      space candidates largeB even wide byteWidth canonical inverseLaw
      within half positive)

end Cryptopals.PaddingSharedReadout47
