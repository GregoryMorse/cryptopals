import SEAElkiesHostAttempt

set_option autoImplicit false

/-! The ordered control flow of Python `_signed_eigenvalue` and C#
`SignedEigenvalue`. Every host operation that can request a torsion split
returns `Except split value`; the first such exception stops the current
leaf. The mathematical content of each callback is proved separately. -/
namespace Cryptopals.SEAElkiesSourceControlFlow

open SchoofSplitTermination SEAElkiesHostMatchLoop
open SEAElkiesSignedScan SEAElkiesSignedScanLoop

/-- A kernel failure returns no residue immediately. Otherwise the positive
comparison precedes the negative comparison, and point addition is called
only when a further scalar remains. -/
def scan (d : Nat) {S : Type*}
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (remaining : List (Fin d)) (acc : List Nat) :
    Except S (Option (List Nat)) :=
  match remaining with
  | [] => .ok (some acc)
  | index :: rest => do
      let passed ← kernel index
      if !passed then return none
      let positive ← compare (index, true)
      let acc := appendHit acc positive (signedScalar d (index, true))
      let negative ← compare (index, false)
      let acc := appendHit acc negative (signedScalar d (index, false))
      let _ ← if rest.isEmpty then Except.ok () else advance index
      scan d kernel compare advance rest acc

/-- The point-order test precedes Frobenius preparation and the signed scan.
The final list must contain exactly one entry. -/
def run (d : Nat) {S : Type*}
    (order : Except S Bool) (prepare : Except S Unit)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit) : Except S (Option Nat) := do
  let passed ← order
  if !passed then return none
  let _ ← prepare
  let entries? ← scan d kernel compare advance (List.finRange d) []
  match entries? with
  | none => return none
  | some entries =>
      if entries.length == 1 then return entries.head? else return none

/-- A split is produced only by an operation actually reached by `run`.
This replaces the unconstrained split selector in `SEAElkiesHostAttempt`. -/
def attempt {F : Type*} [Field F] (f : Polynomial F) (d : Nat)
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
    (component : RuntimeComponent F) : RuntimeAttempt f component :=
  match run d (order component) (prepare component)
      (kernel component) (compare component) (advance component) with
  | .error children => .split children
  | .ok (some scalar) => .result scalar
  | .ok none => .failed

theorem attempt_result_iff {F : Type*} [Field F]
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
    (component : RuntimeComponent F) (scalar : Nat) :
    attempt f d order prepare kernel compare advance component =
      .result scalar ↔
    run d (order component) (prepare component)
      (kernel component) (compare component) (advance component) =
        .ok (some scalar) := by
  cases executed : run d (order component) (prepare component)
      (kernel component) (compare component) (advance component) with
  | error children => simp [attempt, executed]
  | ok result =>
      cases result with
      | none => simp [attempt, executed]
      | some value => simp [attempt, executed]

theorem attempt_split_iff {F : Type*} [Field F]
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
    (component : RuntimeComponent F) (children : RuntimeSplit f component) :
    attempt f d order prepare kernel compare advance component =
      .split children ↔
    run d (order component) (prepare component)
      (kernel component) (compare component) (advance component) =
        .error children := by
  cases executed : run d (order component) (prepare component)
      (kernel component) (compare component) (advance component) with
  | error other => simp [attempt, executed]
  | ok result =>
      cases result with
      | none => simp [attempt, executed]
      | some value => simp [attempt, executed]

theorem scan_pure (d : Nat) {S : Type*} (compare : Fin d × Bool → Bool)
    (remaining : List (Fin d)) (acc : List Nat) :
    scan d (S := S) (fun _ => .ok true)
      (fun pair => .ok (compare pair)) (fun _ => .ok ())
      remaining acc =
        .ok (some (remaining.foldl (sourceStep d compare) acc)) := by
  induction remaining generalizing acc with
  | nil => rfl
  | cons index rest ih =>
      cases rest with
      | nil =>
          rfl
      | cons next tail =>
          change scan d (fun _ => .ok true)
              (fun pair => .ok (compare pair)) (fun _ => .ok ())
              (next :: tail) (sourceStep d compare acc index) =
            .ok (some (((next :: tail).foldl (sourceStep d compare))
              (sourceStep d compare acc index)))
          exact ih _

theorem run_pure (d : Nat) {S : Type*} (compare : Fin d × Bool → Bool) :
    run d (S := S) (.ok true) (.ok ())
      (fun _ => .ok true) (fun pair => .ok (compare pair))
      (fun _ => .ok ()) = .ok (sourceCountResult d compare) := by
  unfold run
  rw [scan_pure]
  unfold sourceCountResult sourceLoopMatches
  cases rows : (List.finRange d).foldl (sourceStep d compare) [] with
  | nil => rfl
  | cons scalar rest =>
      cases rest with
      | nil => rfl
      | cons other tail => rfl

/-- The previous host-attempt model is exactly the split-free,
all-guards-pass specialization of the ordered control-flow program. -/
theorem attempt_pure_eq_host_attempt {F : Type*} [Field F]
    (f : Polynomial F) (d : Nat)
    (compare : ∀ _component : RuntimeComponent F,
      Fin d × Bool → Bool)
    (component : RuntimeComponent F) :
    attempt f d (fun _ => .ok true) (fun _ => .ok ())
      (fun _ _ => .ok true)
      (fun child pair => .ok (compare child pair))
      (fun _ _ => .ok ()) component =
    SEAElkiesHostAttempt.sourceAttempt f d (fun _ => none)
      (fun _ => true) compare component := by
  unfold attempt SEAElkiesHostAttempt.sourceAttempt
  rw [run_pure]
  cases selected : sourceCountResult d (compare component) with
  | none => rfl
  | some scalar => rfl

/-- An accepted recursive host result came from a successful leaf whose
ordered operations returned the sole scalar. -/
theorem accepted_leaf {F : Type*} [Field F]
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
    (accepted : SEAElkiesHostRetryReturn.sourceRetryTrace f
      (attempt f d order prepare kernel compare advance) component =
        some residue) :
    ∃ leaf : RuntimeComponent F,
      run d (order leaf) (prepare leaf)
        (kernel leaf) (compare leaf) (advance leaf) =
          .ok (some residue) ∧ leaf.modulus ∣ component.modulus := by
  obtain ⟨leaf, leafResult, divides⟩ :=
    SEAElkiesHostRetryReturn.source_successful_leaf_divides_parent
      f (attempt f d order prepare kernel compare advance)
      component residue accepted
  exact ⟨leaf, (attempt_result_iff f d order prepare kernel compare advance
    leaf residue).mp leafResult, divides⟩

end Cryptopals.SEAElkiesSourceControlFlow
