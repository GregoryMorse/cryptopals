import SchoofSplitTermination

/-! Geometric correctness and invariant-preserving total completion of the
split-and-restart controller. Invalid, unreachable components need not be
given fictitious torsion points or a constant-result specification. -/
namespace Cryptopals.SchoofRetryController

universe u

open Cryptopals.SchoofSplitTermination

variable {F : Type u} [Field F]

theorem retryTrace_sound_over {K : Type u} [Field K] (hom : F →+* K)
    (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F, RuntimeAttempt f component)
    (trueTrace : K → K → Nat)
    (leafCorrect : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
        ∀ x y, component.compatibleOver hom f x y → residue = trueTrace x y)
    (component : RuntimeComponent F) :
    ∀ residue x y, retryTrace f attempt component = some residue →
      component.compatibleOver hom f x y → residue = trueTrace x y := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
    intro residue x y returned compatible
    cases hstep : attempt component with
    | failed => simp [retryTrace, hstep] at returned
    | result answer =>
      rw [retryTrace, hstep] at returned
      have answerEq : answer = residue := Option.some.inj returned
      exact answerEq.symm.trans (leafCorrect component answer hstep x y compatible)
    | split children =>
      obtain ⟨leftResult, rightResult⟩ :=
        (retryTrace_split_iff f attempt component children residue hstep).mp returned
      rcases children.coversOver hom x y compatible with leftPoint | rightPoint
      · exact ih children.left children.leftSmaller residue x y leftResult leftPoint
      · exact ih children.right children.rightSmaller residue x y rightResult rightPoint

/-- Total completion needs leaf correctness only on reachable valid states.
This avoids an impossible premise that every arbitrary polynomial/sign
pair represents a nonempty torsion component. -/
theorem retryTrace_eq_of_invariant (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F, RuntimeAttempt f component)
    (valid : RuntimeComponent F → Prop) (expected : Nat)
    (splitValid : ∀ component children, valid component →
      attempt component = RuntimeAttempt.split children →
        valid children.left ∧ valid children.right)
    (noFailure : ∀ component, valid component →
      attempt component ≠ RuntimeAttempt.failed)
    (leafCorrect : ∀ component residue, valid component →
      attempt component = RuntimeAttempt.result residue → residue = expected)
    (component : RuntimeComponent F) (componentValid : valid component) :
    retryTrace f attempt component = some expected := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
    cases hstep : attempt component with
    | failed => exact (noFailure component componentValid hstep).elim
    | result residue =>
      rw [retryTrace, hstep, leafCorrect component residue componentValid hstep]
    | split children =>
      obtain ⟨leftValid, rightValid⟩ := splitValid component children componentValid hstep
      have leftEq := ih children.left children.leftSmaller leftValid
      have rightEq := ih children.right children.rightSmaller rightValid
      rw [retryTrace, hstep]
      simp only [leftEq, rightEq, ↓reduceIte]

/-- A nonempty geometric point in each reachable terminal component turns
the pointwise trace theorem into total deterministic controller recovery. -/
theorem retryTrace_eq_of_geometric_leaves {K : Type u} [Field K] (hom : F →+* K)
    (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F, RuntimeAttempt f component)
    (valid : RuntimeComponent F → Prop) (expected : Nat)
    (splitValid : ∀ component children, valid component →
      attempt component = RuntimeAttempt.split children →
        valid children.left ∧ valid children.right)
    (noFailure : ∀ component, valid component →
      attempt component ≠ RuntimeAttempt.failed)
    (leafHasPoint : ∀ component residue, valid component →
      attempt component = RuntimeAttempt.result residue →
        ∃ x y, component.compatibleOver hom f x y)
    (leafCorrect : ∀ component residue, valid component →
      attempt component = RuntimeAttempt.result residue →
        ∀ x y, component.compatibleOver hom f x y → residue = expected)
    (component : RuntimeComponent F) (componentValid : valid component) :
    retryTrace f attempt component = some expected := by
  apply retryTrace_eq_of_invariant f attempt valid expected splitValid
    noFailure ?_ component componentValid
  intro leaf residue leafValid returned
  obtain ⟨x, y, compatible⟩ := leafHasPoint leaf residue leafValid returned
  exact leafCorrect leaf residue leafValid returned x y compatible

end Cryptopals.SchoofRetryController
