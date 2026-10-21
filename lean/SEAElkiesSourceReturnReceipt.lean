import SEAElkiesSourceControlFlow

set_option autoImplicit false

/-! Extract the sole signed match from a successful ordered source scan,
without presupposing a separate match-loop receipt. A comparison that was
not reached may have any value; it cannot affect the successful path. -/
namespace Cryptopals.SEAElkiesSourceReturnReceipt

open SEAElkiesSourceControlFlow SEAElkiesHostMatchLoop
open SEAElkiesSignedScan SEAElkiesSignedScanLoop

def observedBool {S : Type*} (value : Except S Bool) : Bool :=
  match value with
  | .ok hit => hit
  | .error _ => false

theorem scan_success_matches (d : Nat) {S : Type*}
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (remaining : List (Fin d)) (acc : List Nat) (result : List Nat)
    (success : scan d kernel compare advance remaining acc =
      .ok (some result)) :
    result = remaining.foldl
      (sourceStep d (fun pair => observedBool (compare pair))) acc := by
  induction remaining generalizing acc result with
  | nil =>
      simp [scan] at success
      simpa using success.symm
  | cons index rest ih =>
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
                      let nextAcc :=
                        appendHit
                          (appendHit acc positiveHit (signedScalar d (index, true)))
                          negativeHit (signedScalar d (index, false))
                      have step : sourceStep d
                          (fun pair => observedBool (compare pair)) acc index =
                            nextAcc := by
                        simp [sourceStep, nextAcc, observedBool, positive, negative]
                      cases rest with
                      | nil =>
                          rw [scan, checked, positive, negative] at success
                          simp only [List.foldl_cons, List.foldl_nil, step]
                          cases success
                          rfl
                      | cons next tail =>
                          cases moved : advance index with
                          | error split =>
                              rw [scan, checked, positive, negative, moved] at success
                              cases success
                          | ok token =>
                              rw [scan, checked, positive, negative, moved] at success
                              simp only [List.foldl_cons, step]
                              exact ih nextAcc result success

/-- A successful source return itself certifies the one-entry match-loop
receipt for the Booleans actually returned by its comparison callbacks. -/
theorem run_success_count (d : Nat) {S : Type*}
    (order : Except S Bool) (prepare : Except S Unit)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit) (residue : Nat)
    (success : run d order prepare kernel compare advance =
      .ok (some residue)) :
    sourceCountResult d (fun pair => observedBool (compare pair)) =
      some residue := by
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
                  | some entries =>
                      have matchResult := scan_success_matches d kernel compare advance
                        (List.finRange d) [] entries scanned
                      have countEq : sourceCountResult d
                          (fun pair => observedBool (compare pair)) =
                          (if entries.length == 1 then entries.head? else none) := by
                        unfold sourceCountResult sourceLoopMatches
                        rw [← matchResult]
                      rw [run, checked, prepared, scanned] at success
                      have emitted :
                          (if entries.length == 1 then entries.head? else none) =
                            some residue := by
                        cases entries with
                        | nil =>
                            change Except.ok none = Except.ok (some residue) at success
                            cases success
                        | cons scalar rest =>
                            cases rest with
                            | nil =>
                                change Except.ok (some scalar) =
                                  Except.ok (some residue) at success
                                exact Except.ok.inj success
                            | cons other tail =>
                                change Except.ok none = Except.ok (some residue) at success
                                cases success
                      exact countEq.trans emitted

end Cryptopals.SEAElkiesSourceReturnReceipt
