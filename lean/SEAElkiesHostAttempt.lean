import SEAElkiesHostMatchLoop
import SEAElkiesHostRetryReturn
import SchoofSplitTermination

set_option autoImplicit false

/-! The leaf's one-entry append/count return is embedded in the
three-outcome retry attempt. A split selector stands for the first
certified exception reached by the host; proving that the literal
Python/C# exception path yields this selector is a separate refinement.
The leaf check bit covers the initial point-order test and each visited
kernel-membership check. -/
namespace Cryptopals.SEAElkiesHostAttempt

open SchoofSplitTermination SEAElkiesHostMatchLoop

/-- The initial order check precedes the per-scalar kernel checks. The
comparison calls are separate because they can request a component split. -/
def sourceLeafChecks (d : Nat) (orderPassed : Bool)
    (kernelPassed : Fin d → Bool) : Bool :=
  orderPassed && (List.finRange d).all kernelPassed

theorem source_leaf_checks_true_iff (d : Nat) (orderPassed : Bool)
    (kernelPassed : Fin d → Bool) :
    sourceLeafChecks d orderPassed kernelPassed = true ↔
      orderPassed = true ∧ ∀ index : Fin d, kernelPassed index = true := by
  simp [sourceLeafChecks, List.all_eq_true]

def sourceAttempt
    {F : Type*} [Field F] (f : Polynomial F)
    (d : Nat)
    (chooseSplit : ∀ component : RuntimeComponent F,
      Option (RuntimeSplit f component))
    (leafChecks : RuntimeComponent F → Bool)
    (compare : ∀ _component : RuntimeComponent F,
      Fin d × Bool → Bool)
    (component : RuntimeComponent F) : RuntimeAttempt f component :=
  match chooseSplit component with
  | some children => .split children
  | none =>
      if leafChecks component then
        match sourceCountResult d (compare component) with
        | some scalar => .result scalar
        | none => .failed
      else .failed

theorem source_attempt_result_count
    {F : Type*} [Field F] (f : Polynomial F)
    (d : Nat)
    (chooseSplit : ∀ component : RuntimeComponent F,
      Option (RuntimeSplit f component))
    (leafChecks : RuntimeComponent F → Bool)
    (compare : ∀ _component : RuntimeComponent F,
      Fin d × Bool → Bool)
    (component : RuntimeComponent F) (scalar : Nat)
    (returned : sourceAttempt f d chooseSplit leafChecks compare component =
      RuntimeAttempt.result scalar) :
    sourceCountResult d (compare component) = some scalar := by
  cases selected : chooseSplit component with
  | some children =>
      simp [sourceAttempt, selected] at returned
  | none =>
      cases checked : leafChecks component with
      | false => simp [sourceAttempt, selected, checked] at returned
      | true =>
          cases counted : sourceCountResult d (compare component) with
          | none => simp [sourceAttempt, selected, checked, counted] at returned
          | some value =>
              have equal : value = scalar := by
                simpa [sourceAttempt, selected, checked, counted]
                  using returned
              subst value
              rfl

theorem source_attempt_result_iff
    {F : Type*} [Field F] (f : Polynomial F)
    (d : Nat)
    (chooseSplit : ∀ component : RuntimeComponent F,
      Option (RuntimeSplit f component))
    (leafChecks : RuntimeComponent F → Bool)
    (compare : ∀ _component : RuntimeComponent F,
      Fin d × Bool → Bool)
    (component : RuntimeComponent F) (scalar : Nat) :
    sourceAttempt f d chooseSplit leafChecks compare component =
      RuntimeAttempt.result scalar ↔
        chooseSplit component = none ∧
          leafChecks component = true ∧
          sourceCountResult d (compare component) = some scalar := by
  cases selected : chooseSplit component with
  | some children =>
      simp [sourceAttempt, selected]
  | none =>
      cases checked : leafChecks component with
      | false => simp [sourceAttempt, selected, checked]
      | true =>
          cases counted : sourceCountResult d (compare component) with
          | none => simp [sourceAttempt, selected, checked, counted]
          | some value => simp [sourceAttempt, selected, checked, counted]

theorem source_attempt_failed_of_no_match
    {F : Type*} [Field F] (f : Polynomial F)
    (d : Nat)
    (chooseSplit : ∀ component : RuntimeComponent F,
      Option (RuntimeSplit f component))
    (leafChecks : RuntimeComponent F → Bool)
    (compare : ∀ _component : RuntimeComponent F,
      Fin d × Bool → Bool)
    (component : RuntimeComponent F)
    (unsplit : chooseSplit component = none)
    (noMatch : sourceCountResult d (compare component) = none) :
    sourceAttempt f d chooseSplit leafChecks compare component =
      RuntimeAttempt.failed := by
  cases checked : leafChecks component <;>
    simp [sourceAttempt, unsplit, checked, noMatch]

theorem source_attempt_failed_iff
    {F : Type*} [Field F] (f : Polynomial F)
    (d : Nat)
    (chooseSplit : ∀ component : RuntimeComponent F,
      Option (RuntimeSplit f component))
    (leafChecks : RuntimeComponent F → Bool)
    (compare : ∀ _component : RuntimeComponent F,
      Fin d × Bool → Bool)
    (component : RuntimeComponent F) :
    sourceAttempt f d chooseSplit leafChecks compare component =
      RuntimeAttempt.failed ↔
        chooseSplit component = none ∧
          (leafChecks component = false ∨
            sourceCountResult d (compare component) = none) := by
  cases selected : chooseSplit component with
  | some children => simp [sourceAttempt, selected]
  | none =>
      cases checked : leafChecks component with
      | false => simp [sourceAttempt, selected, checked]
      | true =>
          cases counted : sourceCountResult d (compare component) with
          | none => simp [sourceAttempt, selected, checked, counted]
          | some value => simp [sourceAttempt, selected, checked, counted]

theorem source_attempt_split
    {F : Type*} [Field F] (f : Polynomial F)
    (d : Nat)
    (chooseSplit : ∀ component : RuntimeComponent F,
      Option (RuntimeSplit f component))
    (leafChecks : RuntimeComponent F → Bool)
    (compare : ∀ _component : RuntimeComponent F,
      Fin d × Bool → Bool)
    (component : RuntimeComponent F) (children : RuntimeSplit f component)
    (selected : chooseSplit component = some children) :
    sourceAttempt f d chooseSplit leafChecks compare component =
      RuntimeAttempt.split children := by
  simp [sourceAttempt, selected]

/-- An accepted source-shaped retry has a real successful leaf. That leaf
passes every order/kernel guard and returns the sole signed match; its
factor divides the original one. -/
theorem source_retry_accepted_leaf
    {F : Type*} [Field F] (f : Polynomial F)
    (d : Nat)
    (chooseSplit : ∀ component : RuntimeComponent F,
      Option (RuntimeSplit f component))
    (leafChecks : RuntimeComponent F → Bool)
    (compare : ∀ _component : RuntimeComponent F,
      Fin d × Bool → Bool)
    (component : RuntimeComponent F) (residue : Nat)
    (accepted : SEAElkiesHostRetryReturn.sourceRetryTrace f
      (sourceAttempt f d chooseSplit leafChecks compare) component =
        some residue) :
    ∃ leaf : RuntimeComponent F,
      chooseSplit leaf = none ∧
        leafChecks leaf = true ∧
          sourceCountResult d (compare leaf) = some residue ∧
            leaf.modulus ∣ component.modulus := by
  obtain ⟨leaf, leafResult, leafDivides⟩ :=
    SEAElkiesHostRetryReturn.source_successful_leaf_divides_parent
      f (sourceAttempt f d chooseSplit leafChecks compare)
      component residue accepted
  obtain ⟨unsplit, checks, count⟩ :=
    (source_attempt_result_iff f d chooseSplit leafChecks compare
      leaf residue).mp leafResult
  exact ⟨leaf, unsplit, checks, count, leafDivides⟩

end Cryptopals.SEAElkiesHostAttempt
