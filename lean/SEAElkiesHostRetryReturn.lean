import SEAElkiesRetryAncestry

set_option autoImplicit false

/-! Python builds a two-result set at each split; C# applies `Distinct()`
to the same two nullable results. Both return the sole distinct result, or
`None`/`null` when they disagree. A singleton containing `None` still
returns `None`. This module refines that host-shaped aggregation to the
recursive retry controller used by the mathematical proofs. -/
namespace Cryptopals.SEAElkiesHostRetryReturn

open SchoofSplitTermination

universe u

def hostDistinctResult (left right : Option Nat) : Option Nat :=
  let distinct := [left, right].eraseDups
  if distinct.length == 1 then distinct.head?.bind id else none

theorem host_distinct_result_eq (left right : Option Nat) :
    hostDistinctResult left right =
      if left = right then left else none := by
  by_cases equal : left = right
  · subst right
    simp [hostDistinctResult, List.eraseDups_cons]
  · have reversed : right ≠ left := Ne.symm equal
    simp [hostDistinctResult, List.eraseDups_cons, reversed, equal]

noncomputable def sourceRetryTrace
    {F : Type*} [Field F] (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt f component)
    (component : RuntimeComponent F) : Option Nat :=
  match attempt component with
  | .failed => none
  | .result residue => some residue
  | .split children =>
      hostDistinctResult
        (sourceRetryTrace f attempt children.left)
        (sourceRetryTrace f attempt children.right)
termination_by component.rank
decreasing_by
  · exact children.leftSmaller
  · exact children.rightSmaller

theorem source_retry_trace_eq
    {F : Type*} [Field F] (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt f component)
    (component : RuntimeComponent F) :
    sourceRetryTrace f attempt component =
      retryTrace f attempt component := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
      cases hstep : attempt component with
      | failed =>
          simp [sourceRetryTrace, retryTrace, hstep]
      | result residue =>
          simp [sourceRetryTrace, retryTrace, hstep]
      | split children =>
          rw [sourceRetryTrace, retryTrace]
          simp only [hstep]
          rw [host_distinct_result_eq,
            ih children.left children.leftSmaller,
            ih children.right children.rightSmaller]

theorem source_successful_leaf_divides_parent
    {F : Type*} [Field F] (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt f component)
    (component : RuntimeComponent F) (residue : Nat)
    (accepted : sourceRetryTrace f attempt component = some residue) :
    ∃ leaf : RuntimeComponent F,
      attempt leaf = RuntimeAttempt.result residue ∧
        leaf.modulus ∣ component.modulus := by
  rw [source_retry_trace_eq] at accepted
  exact SEAElkiesRetryAncestry.successful_leaf_divides_parent
    f attempt component residue accepted

theorem source_successful_leaf_for_point
    {F K : Type u} [Field F] [Field K]
    (hom : F →+* K) (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt f component)
    (component : RuntimeComponent F)
    (residue : Nat) (x y : K)
    (accepted : sourceRetryTrace f attempt component = some residue)
    (compatible : component.compatibleOver hom f x y) :
    ∃ leaf : RuntimeComponent F,
      attempt leaf = RuntimeAttempt.result residue ∧
        leaf.modulus ∣ component.modulus ∧
          leaf.compatibleOver hom f x y := by
  rw [source_retry_trace_eq] at accepted
  exact SEAElkiesRetryAncestry.successful_leaf_for_point
    hom f attempt component residue x y accepted compatible

end Cryptopals.SEAElkiesHostRetryReturn
