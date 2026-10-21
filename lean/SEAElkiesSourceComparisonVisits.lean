import SEAElkiesSourceReturnReceipt

set_option autoImplicit false

/-! A successful leaf cannot skip a signed comparison. The host loop
visits both signs at every scalar, and any earlier failed guard or split
would have stopped the run before it could return a residue. -/
namespace Cryptopals.SEAElkiesSourceComparisonVisits

open SEAElkiesSourceControlFlow

theorem scan_success_head (d : Nat) {S : Type*}
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (index : Fin d) (rest : List (Fin d)) (acc result : List Nat)
    (success : scan d kernel compare advance (index :: rest) acc =
      .ok (some result)) :
    kernel index = .ok true ∧
      ∃ positive negative,
        compare (index, true) = .ok positive ∧
        compare (index, false) = .ok negative := by
  cases checked : kernel index with
  | error split =>
      rw [scan, checked] at success
      cases success
  | ok passed =>
      cases passed with
      | false =>
          rw [scan, checked] at success
          cases success
      | true =>
          cases positive : compare (index, true) with
          | error split =>
              rw [scan, checked, positive] at success
              cases success
          | ok positiveHit =>
              cases negative : compare (index, false) with
              | error split =>
                  rw [scan, checked, positive, negative] at success
                  cases success
              | ok negativeHit =>
                  exact ⟨rfl, positiveHit, negativeHit, rfl, rfl⟩

theorem scan_success_tail (d : Nat) {S : Type*}
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (index next : Fin d) (rest : List (Fin d)) (acc result : List Nat)
    (success : scan d kernel compare advance (index :: next :: rest) acc =
      .ok (some result)) :
    ∃ nextAcc, scan d kernel compare advance (next :: rest) nextAcc =
      .ok (some result) := by
  obtain ⟨checked, positiveHit, negativeHit, positive, negative⟩ :=
    scan_success_head d kernel compare advance index (next :: rest) acc result success
  cases moved : advance index with
  | error split =>
      rw [scan, checked, positive, negative, moved] at success
      cases success
  | ok token =>
      rw [scan, checked, positive, negative, moved] at success
      exact ⟨SEAElkiesHostMatchLoop.appendHit
        (SEAElkiesHostMatchLoop.appendHit acc positiveHit
          (SEAElkiesSignedScan.signedScalar d (index, true)))
        negativeHit (SEAElkiesSignedScan.signedScalar d (index, false)), success⟩

theorem scan_success_visits (d : Nat) {S : Type*}
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (remaining : List (Fin d)) (acc result : List Nat)
    (index : Fin d) (member : index ∈ remaining)
    (success : scan d kernel compare advance remaining acc =
      .ok (some result)) :
    ∃ positive negative,
      compare (index, true) = .ok positive ∧
      compare (index, false) = .ok negative := by
  induction remaining generalizing acc result with
  | nil => simp at member
  | cons head rest ih =>
      rcases List.mem_cons.mp member with equal | tailMember
      · subst head
        obtain ⟨_, positive, negative, positiveCall, negativeCall⟩ :=
          scan_success_head d kernel compare advance index rest acc result success
        exact ⟨positive, negative, positiveCall, negativeCall⟩
      · cases rest with
        | nil => simp at tailMember
        | cons next tail =>
            obtain ⟨nextAcc, tailSuccess⟩ :=
              scan_success_tail d kernel compare advance head next tail acc result success
            exact ih nextAcc result tailMember tailSuccess

end Cryptopals.SEAElkiesSourceComparisonVisits
