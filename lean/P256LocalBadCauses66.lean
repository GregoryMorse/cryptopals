import P256SignedFailureEvents

set_option autoImplicit false

namespace Cryptopals.P256LocalBadCauses66

open P256SignedCandidateScan P256SignedScanPrefix
  P256SignedRecovery P256SignedFailureEvents

/-- At a nonfinal stage, a local failure is exactly a true-label rejection
or a rival that remains through the finite scan. -/
theorem nonfinal_local_bad_causes {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (state : S)
    (known : List Int) (accumulator actual : Int) (rest : List Int)
    (nonfinal : rest ≠ [])
    (included : actual ∈ stageCandidates order known accumulator) :
    ¬ LocalGood order budget source state known accumulator actual rest ↔
      (∃ index < budget,
        rejectsAt (fun current => source current known) state
          (stageCandidates order known accumulator) actual index) ∨
      (∃ rival ∈ stageCandidates order known accumulator,
        rival ≠ actual ∧
          survives (fun current => source current known) state
            (stageCandidates order known accumulator) actual rival budget) := by
  rw [local_bad_iff_bad_scan order budget source state known
    accumulator actual rest nonfinal included]
  exact bad_scan_has_call_or_rival
    (fun current => source current known) budget state
    (stageCandidates order known accumulator) actual included

/-- At the final stage, rival separation is not required; failure is exactly
a rejection of the true label during the finite scan. -/
theorem final_local_bad_causes {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (state : S)
    (known : List Int) (accumulator actual : Int)
    (included : actual ∈ stageCandidates order known accumulator) :
    ¬ LocalGood order budget source state known accumulator actual [] ↔
      ∃ index < budget,
        rejectsAt (fun current => source current known) state
          (stageCandidates order known accumulator) actual index := by
  let next : S → Observation × S := fun current => source current known
  let candidates := stageCandidates order known accumulator
  have localIff :
      LocalGood order budget source state known accumulator actual [] ↔
        retained next state candidates actual budget := by
    simp only [LocalGood, ne_eq, not_true_eq_false, false_implies, and_true]
    constructor
    · intro agreement
      exact (scan_membership next budget state candidates actual).2
        ⟨included, agreement⟩
    · intro present
      exact ((scan_membership next budget state candidates actual).1 present).2
  rw [localIff]
  exact lost_iff_rejected next state candidates actual included budget

end Cryptopals.P256LocalBadCauses66
