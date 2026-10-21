import SEAElkiesHostRetryReturn
import SEAElkiesReachedTrajectory
import SchoofIntegerSplitInvariant

set_option autoImplicit false

/-! A successful recursive retry cannot escape the invariant maintained
by every checked split. This carries the source's normalized child roots
and algebraic component validity to the leaf that supplies the residue. -/
namespace Cryptopals.SEAElkiesCheckedRetryInvariant

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesReachedTrajectory SEAElkiesHostRetryReturn

theorem successful_leaf_valid_normalized
    {F : Type*} [Field F]
    (original f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt f component)
    (splitInvariant : ∀ (component : RuntimeComponent F)
        (children : RuntimeSplit f component),
      Valid original f component → RootNormalized component →
      attempt component = .split children →
      SchoofIntegerSplitInvariant.Preserved original f children ∧
      RootNormalized children.left ∧ RootNormalized children.right)
    (component : RuntimeComponent F) :
    ∀ (_valid : Valid original f component)
      (_normalized : RootNormalized component) (residue : Nat),
      sourceRetryTrace f attempt component = some residue →
      ∃ leaf : RuntimeComponent F,
        attempt leaf = .result residue ∧
        leaf.modulus ∣ component.modulus ∧
        Valid original f leaf ∧ RootNormalized leaf := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
      intro valid normalized residue accepted
      cases step : attempt component with
      | failed =>
          simp [sourceRetryTrace, step] at accepted
      | result answer =>
          have equal : answer = residue := by
            simpa [sourceRetryTrace, step] using accepted
          subst answer
          exact ⟨component, step, dvd_refl _, valid, normalized⟩
      | split children =>
          obtain ⟨preserved, leftRoot, _⟩ :=
            splitInvariant component children valid normalized step
          have acceptedRetry : retryTrace f attempt component =
              some residue := by
            rw [← source_retry_trace_eq]
            exact accepted
          have childAccepted :=
            (retryTrace_split_iff f attempt component children residue
              step).mp acceptedRetry
          have leftAccepted : sourceRetryTrace f attempt children.left =
              some residue := by
            rw [source_retry_trace_eq]
            exact childAccepted.1
          obtain ⟨leaf, leafResult, leafDivides, leafValid,
              leafRoot⟩ :=
            ih children.left children.leftSmaller preserved.1 leftRoot
              residue leftAccepted
          exact ⟨leaf, leafResult,
            dvd_trans leafDivides children.leftDivides,
            leafValid, leafRoot⟩

end Cryptopals.SEAElkiesCheckedRetryInvariant
