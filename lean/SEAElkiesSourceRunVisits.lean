import SEAElkiesSourceComparisonVisits

set_option autoImplicit false

/-! Lift comparison visitation from a successful scan to a returned
source attempt. -/
namespace Cryptopals.SEAElkiesSourceComparisonVisits

open SchoofSplitTermination SEAElkiesSourceControlFlow

theorem run_success_scan (d : Nat) {S : Type*}
    (order : Except S Bool) (prepare : Except S Unit)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit) (residue : Nat)
    (success : run d order prepare kernel compare advance =
      .ok (some residue)) :
    ∃ entries, scan d kernel compare advance (List.finRange d) [] =
      .ok (some entries) := by
  cases checked : order with
  | error split =>
      rw [run, checked] at success
      cases success
  | ok passed =>
      cases passed with
      | false =>
          rw [run, checked] at success
          cases success
      | true =>
          cases prepared : prepare with
          | error split =>
              rw [run, checked, prepared] at success
              cases success
          | ok token =>
              cases scanned : scan d kernel compare advance (List.finRange d) [] with
              | error split =>
                  rw [run, checked, prepared, scanned] at success
                  cases success
              | ok entries? =>
                  cases entries? with
                  | none =>
                      rw [run, checked, prepared, scanned] at success
                      cases success
                  | some entries => exact ⟨entries, rfl⟩

theorem run_success_visits (d : Nat) {S : Type*}
    (order : Except S Bool) (prepare : Except S Unit)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit) (residue : Nat)
    (success : run d order prepare kernel compare advance =
      .ok (some residue)) (index : Fin d) :
    ∃ positive negative,
      compare (index, true) = .ok positive ∧
      compare (index, false) = .ok negative := by
  obtain ⟨entries, scanned⟩ := run_success_scan d
    order prepare kernel compare advance residue success
  exact scan_success_visits d kernel compare advance
    (List.finRange d) [] entries index (by simp) scanned

theorem attempt_result_visits {F : Type*} [Field F]
    (f : Polynomial F) (d : Nat)
    (order : ∀ component : RuntimeComponent F,
      Except (RuntimeSplit f component) Bool)
    (prepare : ∀ component : RuntimeComponent F,
      Except (RuntimeSplit f component) Unit)
    (kernel : ∀ component : RuntimeComponent F,
      Fin d → Except (RuntimeSplit f component) Bool)
    (compare : ∀ component : RuntimeComponent F,
      Fin d × Bool → Except (RuntimeSplit f component) Bool)
    (advance : ∀ component : RuntimeComponent F,
      Fin d → Except (RuntimeSplit f component) Unit)
    (component : RuntimeComponent F) (residue : Nat)
    (returned : attempt f d order prepare kernel compare advance component =
      .result residue) (candidate : Fin d × Bool) :
    ∃ hit, compare component candidate = .ok hit := by
  have successfulRun :=
    (attempt_result_iff f d order prepare kernel compare advance
      component residue).mp returned
  obtain ⟨positive, negative, positiveCall, negativeCall⟩ :=
    run_success_visits d (order component) (prepare component)
      (kernel component) (compare component) (advance component)
      residue successfulRun candidate.1
  cases candidate with
  | mk index sign =>
      cases sign with
      | false => exact ⟨negative, negativeCall⟩
      | true => exact ⟨positive, positiveCall⟩

end Cryptopals.SEAElkiesSourceComparisonVisits
