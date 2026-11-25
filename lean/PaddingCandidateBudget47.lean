import PaddingUniformBudget
import CollisionUniformCounting

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingCandidateBudget47

open PaddingIntervals PaddingUniformBudget

/-- Allocate the rival-survival budget to the candidates actually present,
instead of every canonical residue below the modulus. -/
def candidateTrials (count : Nat) : Nat :=
  separationBlock * (129 + CollisionProbabilityBudget.unionBits (max 1 count))

theorem two_candidate_trials : candidateTrials 2 = 34078720 := by
  decide +kernel

theorem two_candidate_less_than_full_768 :
    candidateTrials 2 < recoveryTrials (2 ^ 768 - 1) := by
  rw [two_candidate_trials, fallback_query_caps.2]
  decide

/-- Exact finite-space avoidance bound for one rival, with a caller-supplied
number of rivals. The per-query count comes from the existing arithmetic
separation theorem. -/
theorem candidate_recovery_count_budget
    (message rival inverse b : Int) (population count : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (canonicalRival : 0 ≤ rival ∧ rival < (population : Int))
    (different : message ≠ rival)
    (inverseLaw : (message * inverse) % (population : Int) = 1) :
    max 1 count * Fintype.card {draw : Fin (candidateTrials count) → Fin population //
      ∀ index, draw index ∉ goodQueries message rival b population} * 2 ^ 129 ≤
        population ^ candidateTrials count := by
  classical
  rw [CollisionUniformCounting.avoidance_count]
  have covered := good_queries_covered message rival inverse b population
    largeB even wide byteWidth canonicalMessage canonicalRival different inverseLaw
  have within := Finset.card_le_univ
    (s := goodQueries message rival b population)
  simp only [Fintype.card_fin] at within
  have half := CollisionProbabilityBudget.good_choice_block_halves population
    (goodQueries message rival b population).card separationBlock within
    (by decide) covered
  exact CollisionProbabilityBudget.block_union_budget population
    (goodQueries message rival b population).card separationBlock (max 1 count) 129
    (CollisionProbabilityBudget.unionBits (max 1 count)) half
    (CollisionProbabilityBudget.event_allocation (max 1 count))

noncomputable def survivingCandidateEvent
    (message b : Int) (population : Nat) (candidates : Finset (Fin population)) :
    Finset (Fin (candidateTrials candidates.card) → Fin population) := by
  classical
  exact Finset.univ.filter (fun draw => ∃ rival ∈ candidates,
    (rival.val : Int) ≠ message ∧
      ∀ index, draw index ∉ goodQueries message (rival.val : Int) b population)

/-- The union bound charges only the supplied candidate set, including the
empty and singleton cases. The count is exact on the finite uniform draw
space; no empirical or independent-accepted-draw premise is used. -/
theorem candidate_union_count_budget
    (message inverse b : Int) (population : Nat)
    (candidates : Finset (Fin population))
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1) :
    (survivingCandidateEvent message b population candidates).card * 2 ^ 129 ≤
      population ^ candidateTrials candidates.card := by
  classical
  let fiber := fun rival : Fin population =>
    (Finset.univ : Finset (Fin (candidateTrials candidates.card) → Fin population)).filter
      (fun draw => (rival.val : Int) ≠ message ∧
        ∀ index, draw index ∉
          goodQueries message (rival.val : Int) b population)
  let events := max 1 candidates.card
  have positiveEvents : 0 < events := by dsimp only [events]; omega
  have candidateCountLe : candidates.card ≤ events := by dsimp only [events]; omega
  have covered : survivingCandidateEvent message b population candidates ⊆
      candidates.biUnion fiber := by
    intro draw member
    obtain ⟨rival, rivalMember, different, survives⟩ :=
      (Finset.mem_filter.mp member).2
    exact Finset.mem_biUnion.mpr ⟨rival, rivalMember,
      Finset.mem_filter.mpr ⟨Finset.mem_univ _, different, survives⟩⟩
  have each : ∀ rival ∈ candidates,
      events * ((fiber rival).card * 2 ^ 129) ≤
        population ^ candidateTrials candidates.card := by
    intro rival rivalMember
    by_cases same : (rival.val : Int) = message
    · simp only [fiber, same, ne_eq, not_true_eq_false, false_and,
        Finset.filter_false, Finset.card_empty, Nat.zero_mul, Nat.mul_zero,
        Nat.zero_le]
    · have bound := candidate_recovery_count_budget message
        (rival.val : Int) inverse b population candidates.card
        largeB even wide byteWidth canonicalMessage
        ⟨by omega, by have below := rival.isLt; omega⟩
        (by omega) inverseLaw
      simpa only [fiber, same, ne_eq, not_false_eq_true, true_and,
        Fintype.card_subtype, Nat.mul_assoc] using bound
  have total : events *
      ((∑ rival ∈ candidates, (fiber rival).card) * 2 ^ 129) ≤
        candidates.card * population ^ candidateTrials candidates.card := by
    calc
      _ = ∑ rival ∈ candidates,
          events * ((fiber rival).card * 2 ^ 129) := by
        rw [Finset.sum_mul, Finset.mul_sum]
      _ ≤ ∑ _rival ∈ candidates,
          population ^ candidateTrials candidates.card :=
        Finset.sum_le_sum (fun rival member => each rival member)
      _ = _ := by simp
  have scaled : candidates.card * population ^ candidateTrials candidates.card ≤
      events * population ^ candidateTrials candidates.card :=
    Nat.mul_le_mul_right _ candidateCountLe
  have sumBound := Nat.le_of_mul_le_mul_left (total.trans scaled) positiveEvents
  have counted : (survivingCandidateEvent message b population candidates).card ≤
      ∑ rival ∈ candidates, (fiber rival).card :=
    (Finset.card_le_card covered).trans Finset.card_biUnion_le
  exact (Nat.mul_le_mul_right (2 ^ 129) counted).trans sumBound

end Cryptopals.PaddingCandidateBudget47
