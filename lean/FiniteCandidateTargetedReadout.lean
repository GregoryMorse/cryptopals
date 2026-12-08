import PaddingSeparationCount
import CollisionProbabilityBudget

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.FiniteCandidateTargetedReadout

open PaddingIntervals Cryptopals.PaddingSeparationCount
open Cryptopals.CollisionProbabilityBudget

def targetedQuery (candidateInverse target modulus : Int) : Int :=
  (candidateInverse * target) % modulus

theorem candidate_accepts_target (candidate candidateInverse target modulus b : Int)
    (wide : 6 * b ≤ modulus)
    (inPrefix : 2 * b ≤ target ∧ target < 3 * b)
    (inverseLaw : (candidate * candidateInverse) % modulus = 1) :
    PrefixAccepted (candidate * targetedQuery candidateInverse target modulus)
      modulus b := by
  have canonical : 0 ≤ target ∧ target < modulus := by omega
  have residue := PaddingSearchBoundary.inverse_query_residue
    candidate candidateInverse target modulus inverseLaw canonical
  simp only [PrefixAccepted, targetedQuery, residue]
  exact inPrefix

theorem wrong_candidate_rejects_target
    (actual candidateInverse target modulus b : Int)
    (rejected : target ∈ rejectedValues
      ((actual * candidateInverse) % modulus) modulus b) :
    ¬PrefixAccepted (actual * targetedQuery candidateInverse target modulus)
      modulus b := by
  have rejection := (rejected_mem target
    ((actual * candidateInverse) % modulus) modulus b).mp rejected
  intro accepted
  apply rejection.2.2
  unfold PrefixAccepted at accepted ⊢
  dsimp [targetedQuery] at accepted
  rw [PaddingSeparationCount.query_rival_residue] at accepted
  exact accepted

theorem targeted_rejection_quarter
    (actual candidate candidateInverse modulus b : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ modulus)
    (actualCanonical : 0 ≤ actual ∧ actual < modulus)
    (candidateCanonical : 0 ≤ candidate ∧ candidate < modulus)
    (different : actual ≠ candidate)
    (inverseLaw : (candidate * candidateInverse) % modulus = 1) :
    b ≤ 4 * ((rejectedValues
      ((actual * candidateInverse) % modulus) modulus b).length : Int) := by
  let ratio := (actual * candidateInverse) % modulus
  have ratioCanonical : 0 ≤ ratio ∧ ratio < modulus :=
    ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ (by omega)⟩
  have ratioNotOne : ratio ≠ 1 := by
    intro one
    exact different ((inverse_ratio_identifies candidate actual
      candidateInverse modulus candidateCanonical actualCanonical
      inverseLaw one).symm)
  have overlapBound := overlap_three_quarters ratio modulus b
    largeB even wide ratioCanonical ratioNotOne
  have partition := overlap_rejected_partition ratio modulus b
  have size : ((b.toNat : Nat) : Int) = b := Int.toNat_of_nonneg (by omega)
  have partitionInt : ((overlap ratio modulus b).length : Int) +
      ((rejectedValues ratio modulus b).length : Int) = b := by
    have p := congrArg (fun x : Nat => (x : Int)) partition
    simpa only [Nat.cast_add, size] using p
  change b ≤ 4 * ((rejectedValues ratio modulus b).length : Int)
  omega

def targetedTrials (candidateCount : Nat) : Nat :=
  4 * (129 + unionBits (max 1 candidateCount))

theorem two_candidate_trials : targetedTrials 2 = 520 := by decide

theorem targeted_per_candidate_allocation
    (actual candidate candidateInverse modulus b : Int) (candidateCount : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ modulus)
    (actualCanonical : 0 ≤ actual ∧ actual < modulus)
    (candidateCanonical : 0 ≤ candidate ∧ candidate < modulus)
    (different : actual ≠ candidate)
    (inverseLaw : (candidate * candidateInverse) % modulus = 1) :
    max 1 candidateCount *
      (overlap ((actual * candidateInverse) % modulus) modulus b).length ^
        targetedTrials candidateCount * 2 ^ 129 ≤
      b.toNat ^ targetedTrials candidateCount := by
  let ratio := (actual * candidateInverse) % modulus
  let good := (rejectedValues ratio modulus b).length
  let events := max 1 candidateCount
  have partition := overlap_rejected_partition ratio modulus b
  have within : good ≤ b.toNat := by dsimp [good]; omega
  have goodQuarter : b ≤ 4 * (good : Int) :=
    targeted_rejection_quarter actual candidate candidateInverse modulus b
      largeB even wide actualCanonical candidateCanonical different inverseLaw
  have covered : b.toNat ≤ 4 * good := by
    have size : ((b.toNat : Nat) : Int) = b := Int.toNat_of_nonneg (by omega)
    omega
  have half := good_choice_block_halves b.toNat good 4 within (by decide) covered
  have budget := block_union_budget b.toNat good 4 events 129
    (unionBits events) half (event_allocation events)
  have bad : b.toNat - good = (overlap ratio modulus b).length := by
    dsimp [good]
    omega
  simpa only [targetedTrials, events, ratio, bad] using budget

end Cryptopals.FiniteCandidateTargetedReadout
