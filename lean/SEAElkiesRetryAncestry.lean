import SEAElkiesSplitAncestry

set_option autoImplicit false

/-! A successful split-and-retry run reaches a successful leaf whose
factor divides the initial factor. The split type itself carries the
source-checked child divisibility certificates. -/
namespace Cryptopals.SEAElkiesRetryAncestry

open SchoofSplitTermination

universe u

theorem successful_leaf_divides_parent
    {F : Type*} [Field F] (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt f component)
    (component : RuntimeComponent F) (residue : Nat)
    (accepted : retryTrace f attempt component = some residue) :
    ∃ leaf : RuntimeComponent F,
      attempt leaf = RuntimeAttempt.result residue ∧
        leaf.modulus ∣ component.modulus := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
      classical
      cases hstep : attempt component with
      | failed => simp [retryTrace, hstep] at accepted
      | result answer =>
          rw [retryTrace, hstep] at accepted
          have equal : answer = residue := Option.some.inj accepted
          exact ⟨component, by simpa [equal] using hstep, dvd_refl _⟩
      | split children =>
          have childAccepted :=
            (retryTrace_split_iff f attempt component children residue
              hstep).mp accepted
          obtain ⟨leaf, leafResult, leafDivides⟩ :=
            ih children.left children.leftSmaller childAccepted.1
          exact ⟨leaf, leafResult,
            dvd_trans leafDivides children.leftDivides⟩

theorem successful_leaf_for_point
    {F K : Type u} [Field F] [Field K]
    (hom : F →+* K) (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt f component)
    (component : RuntimeComponent F) :
    ∀ residue (x y : K),
      retryTrace f attempt component = some residue →
      component.compatibleOver hom f x y →
      ∃ leaf : RuntimeComponent F,
        attempt leaf = RuntimeAttempt.result residue ∧
          leaf.modulus ∣ component.modulus ∧
            leaf.compatibleOver hom f x y := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
      intro residue x y accepted compatible
      classical
      cases hstep : attempt component with
      | failed => simp [retryTrace, hstep] at accepted
      | result answer =>
          rw [retryTrace, hstep] at accepted
          have equal : answer = residue := Option.some.inj accepted
          exact ⟨component, by simpa [equal] using hstep,
            dvd_refl _, compatible⟩
      | split children =>
          have childAccepted :=
            (retryTrace_split_iff f attempt component children residue
              hstep).mp accepted
          rcases children.coversOver hom x y compatible with
            leftCompatible | rightCompatible
          · obtain ⟨leaf, leafResult, leafDivides, leafCompatible⟩ :=
              ih children.left children.leftSmaller residue x y
                childAccepted.1 leftCompatible
            exact ⟨leaf, leafResult,
              dvd_trans leafDivides children.leftDivides,
              leafCompatible⟩
          · obtain ⟨leaf, leafResult, leafDivides, leafCompatible⟩ :=
              ih children.right children.rightSmaller residue x y
                childAccepted.2 rightCompatible
            exact ⟨leaf, leafResult,
              dvd_trans leafDivides children.rightDivides,
              leafCompatible⟩

end Cryptopals.SEAElkiesRetryAncestry
