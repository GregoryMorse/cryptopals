import SEAElkiesCheckedRetryInvariant
import SEAElkiesRetryAcceptance

set_option autoImplicit false

/-! Every point covered by a successful checked retry belongs to a
valid normalized successful leaf. This transports a leaf theorem whose
premises require those invariants across both branches of every split. -/
namespace Cryptopals.SEAElkiesRetryInvariantCoverage

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesHostRetryReturn SEAElkiesReachedTrajectory

universe u

theorem successful_property_over_valid
    {F E : Type u} [Field F] [Field E]
    (hom : F →+* E) (original curve : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt curve component)
    (splitInvariant : ∀ (component : RuntimeComponent F)
        (children : RuntimeSplit curve component),
      Valid original curve component → RootNormalized component →
      attempt component = .split children →
      SchoofIntegerSplitInvariant.Preserved original curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right)
    (property : E → E → Prop)
    (leafProperty : ∀ component residue,
      Valid original curve component → RootNormalized component →
      attempt component = .result residue →
      ∀ x y, component.compatibleOver hom curve x y → property x y)
    (component : RuntimeComponent F) :
    ∀ (_valid : Valid original curve component)
      (_normalized : RootNormalized component) (residue : Nat),
      sourceRetryTrace curve attempt component = some residue →
      ∀ x y, component.compatibleOver hom curve x y → property x y := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
      intro valid normalized residue returned x y compatible
      cases step : attempt component with
      | failed => simp [sourceRetryTrace, step] at returned
      | result answer =>
          exact leafProperty component answer valid normalized step
            x y compatible
      | split children =>
          obtain ⟨preserved, leftNormalized, rightNormalized⟩ :=
            splitInvariant component children valid normalized step
          have retry : retryTrace curve attempt component = some residue := by
            rw [← source_retry_trace_eq]
            exact returned
          obtain ⟨leftResult, rightResult⟩ :=
            (retryTrace_split_iff curve attempt component children
              residue step).mp retry
          rcases children.coversOver hom x y compatible with leftPoint | rightPoint
          · exact ih children.left children.leftSmaller preserved.1
              leftNormalized residue (by
                rw [source_retry_trace_eq]
                exact leftResult) x y leftPoint
          · exact ih children.right children.rightSmaller preserved.2.1
              rightNormalized residue (by
                rw [source_retry_trace_eq]
                exact rightResult) x y rightPoint

/-- In addition to transporting a proposition about a covered point,
retain the particular successful child that covers it. This is needed
when the signed scan and the kernel transcript must refer to one leaf. -/
theorem successful_leaf_for_point_valid_normalized
    {F E : Type u} [Field F] [Field E]
    (hom : F →+* E) (original curve : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt curve component)
    (splitInvariant : ∀ (component : RuntimeComponent F)
        (children : RuntimeSplit curve component),
      Valid original curve component → RootNormalized component →
      attempt component = .split children →
      SchoofIntegerSplitInvariant.Preserved original curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right)
    (component : RuntimeComponent F) :
    ∀ (_valid : Valid original curve component)
      (_normalized : RootNormalized component) (residue : Nat),
      sourceRetryTrace curve attempt component = some residue →
      ∀ x y, component.compatibleOver hom curve x y →
      ∃ leaf : RuntimeComponent F,
        attempt leaf = .result residue ∧
        leaf.modulus ∣ component.modulus ∧
        Valid original curve leaf ∧ RootNormalized leaf ∧
        leaf.compatibleOver hom curve x y := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
      intro valid normalized residue returned x y compatible
      cases step : attempt component with
      | failed => simp [sourceRetryTrace, step] at returned
      | result answer =>
          have equal : answer = residue := by
            simpa [sourceRetryTrace, step] using returned
          subst answer
          exact ⟨component, step, dvd_refl _, valid, normalized,
            compatible⟩
      | split children =>
          obtain ⟨preserved, leftNormalized, rightNormalized⟩ :=
            splitInvariant component children valid normalized step
          have retry : retryTrace curve attempt component = some residue := by
            rw [← source_retry_trace_eq]
            exact returned
          obtain ⟨leftResult, rightResult⟩ :=
            (retryTrace_split_iff curve attempt component children
              residue step).mp retry
          rcases children.coversOver hom x y compatible with
            leftPoint | rightPoint
          · obtain ⟨leaf, leafResult, leafDivides, leafValid,
                leafNormalized, leafPoint⟩ :=
              ih children.left children.leftSmaller preserved.1
                leftNormalized residue (by
                  rw [source_retry_trace_eq]
                  exact leftResult) x y leftPoint
            exact ⟨leaf, leafResult,
              dvd_trans leafDivides children.leftDivides,
              leafValid, leafNormalized, leafPoint⟩
          · obtain ⟨leaf, leafResult, leafDivides, leafValid,
                leafNormalized, leafPoint⟩ :=
              ih children.right children.rightSmaller preserved.2.1
                rightNormalized residue (by
                  rw [source_retry_trace_eq]
                  exact rightResult) x y rightPoint
            exact ⟨leaf, leafResult,
              dvd_trans leafDivides children.rightDivides,
              leafValid, leafNormalized, leafPoint⟩

end Cryptopals.SEAElkiesRetryInvariantCoverage
