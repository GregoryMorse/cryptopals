import PaddingSharedJoint47
import PaddingCandidateBudget47

set_option autoImplicit false

namespace Cryptopals.PaddingSharedCandidate47

open PaddingUniformBudget PaddingCandidateBudget47 PaddingSharedJoint47

noncomputable def rivals (population : Nat) (message : Int)
    (candidates : Finset (Fin population)) : Finset (Fin population) := by
  classical
  exact candidates.filter (fun rival => (rival.val : Int) ≠ message)

/-- Specialize the shared raw-word failure bound to the arithmetic
separating-query set for every candidate distinct from the true message. -/
theorem candidate_joint_bad_budget (message inverse b : Int)
    (population space : Nat) (candidates : Finset (Fin population))
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (positive : 0 < population) :
    (jointBad population space (candidateTrials candidates.card)
      (candidateTrials candidates.card) (rivals population message candidates)
      (fun rival => goodQueries message (rival.val : Int) b population)).card *
        2 ^ 128 ≤
          Fintype.card (PaddingSharedSamplerTail47.SharedBlocks space
            (candidateTrials candidates.card)) := by
  classical
  let base := candidateTrials candidates.card
  have enough : 129 ≤ base := by
    dsimp [base, candidateTrials, separationBlock]
    omega
  have positiveEvents : 0 < max 1 candidates.card := by omega
  have rivalCount : (rivals population message candidates).card ≤
      max 1 candidates.card := by
    exact (Finset.card_filter_le _ _).trans (Nat.le_max_right _ _)
  have each : ∀ rival ∈ rivals population message candidates,
      max 1 candidates.card *
        (population - (goodQueries message (rival.val : Int) b population).card) ^
          base * 2 ^ 129 ≤ population ^ base := by
    intro rival member
    have different : (rival.val : Int) ≠ message :=
      (Finset.mem_filter.mp member).2
    have h := candidate_recovery_count_budget message (rival.val : Int)
      inverse b population candidates.card largeB even wide byteWidth
      canonicalMessage ⟨by omega, by have below := rival.isLt; omega⟩
      (by omega) inverseLaw
    simpa only [base, CollisionUniformCounting.avoidance_count] using h
  exact joint_bad_budget population space base base (max 1 candidates.card)
    (rivals population message candidates)
    (fun rival => goodQueries message (rival.val : Int) b population)
    within half positive enough positiveEvents rivalCount each

end Cryptopals.PaddingSharedCandidate47
