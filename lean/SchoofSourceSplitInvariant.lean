import SchoofSplitComplexity

/-! Invariant and work-budget certificates for the actual split constructors.
These are the local obligations consumed by the terminating retry theorem. -/
namespace Cryptopals.SchoofSourceSplitInvariant

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofSplitComplexity

universe u

variable {F : Type u} [Field F]

theorem factor_arrays_invariant (original f : Polynomial F)
    (parent left right : List F) (yRoot : Option (Polynomial F))
    (parentValid : Valid original f ⟨fromCoefficients parent, yRoot⟩)
    (factorCertificate : fromCoefficients parent = fromCoefficients left * fromCoefficients right)
    (leftMonic : (fromCoefficients left).Monic)
    (leftLong : 1 < left.length) (rightLong : 1 < right.length)
    (leftTop : left.getLast (by intro empty; simp [empty] at leftLong) ≠ 0)
    (rightTop : right.getLast (by intro empty; simp [empty] at rightLong) ≠ 0) :
    let children := RuntimeSplit.ofFactorArrays f parent left right yRoot
      factorCertificate leftLong rightLong leftTop rightTop
    Valid original f children.left ∧ Valid original f children.right ∧
      weight children.left + weight children.right = weight ⟨fromCoefficients parent, yRoot⟩ := by
  have productMonic : (fromCoefficients left * fromCoefficients right).Monic := by
    rw [← factorCertificate]
    exact parentValid.monic
  have rightMonic : (fromCoefficients right).Monic := by
    have leading := productMonic.leadingCoeff
    simpa only [Polynomial.Monic, Polynomial.leadingCoeff_mul,
      leftMonic.leadingCoeff, _root_.one_mul] using leading
  have parentProduct : Valid original f ⟨fromCoefficients left * fromCoefficients right, yRoot⟩ := by
    rwa [← factorCertificate]
  have childValid := factor_children_valid original f (fromCoefficients left)
    (fromCoefficients right) yRoot parentProduct leftMonic rightMonic
    (positive_degree_of_trimmed_array left leftLong leftTop)
    (positive_degree_of_trimmed_array right rightLong rightTop)
  exact ⟨childValid.1, childValid.2,
    factor_arrays_weight_conserved f parent left right yRoot factorCertificate
      leftLong rightLong leftTop rightTop⟩

theorem signed_root_invariant (original modulus u v f inverse quotient : Polynomial F)
    (parentValid : Valid original f ⟨modulus, none⟩)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    let children := RuntimeSplit.ofSignedRoot modulus u v f inverse quotient normZero certificate
    Valid original f children.left ∧ Valid original f children.right ∧
      weight children.left + weight children.right = weight ⟨modulus, none⟩ := by
  have childValid := signed_children_valid original modulus u v f inverse quotient
    parentValid normZero certificate
  exact ⟨childValid.1, childValid.2,
    signed_root_weight_conserved modulus u v f inverse quotient normZero certificate⟩

/-- Compose the geometric leaf theorem, actual component invariants, and
finite retry budget. No nonempty-leaf axiom or global correctness premise
on invalid/unreachable components is required. Valid reachable components
must have a certified no-failure attempt. Concrete trace semantics
and the actual source split selection must instantiate the two callbacks. -/
theorem retryTrace_correct_with_budget {K : Type u} [Field K] [IsAlgClosed K]
    (hom : F →+* K) (original f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F, RuntimeAttempt f component)
    (expected : Nat)
    (splitInvariant : ∀ component children, Valid original f component →
      attempt component = RuntimeAttempt.split children →
        Valid original f children.left ∧ Valid original f children.right ∧
          weight children.left + weight children.right = weight component)
    (noFailure : ∀ component, Valid original f component →
      attempt component ≠ RuntimeAttempt.failed)
    (leafCorrect : ∀ component residue, Valid original f component →
      attempt component = RuntimeAttempt.result residue →
        ∀ x y, component.compatibleOver hom f x y → residue = expected)
    (component : RuntimeComponent F) (valid : Valid original f component) :
    retryTrace f attempt component = some expected ∧
      attempts f attempt component ≤ 2 * weight component - 1 := by
  refine ⟨?_, attempts_le_twice_weight_sub_one original f attempt splitInvariant component valid⟩
  apply Cryptopals.SchoofRetryController.retryTrace_eq_of_geometric_leaves
    hom f attempt (Valid original f) expected ?_ noFailure ?_
    leafCorrect component valid
  · intro parent children parentValid requested
    have preserved := splitInvariant parent children parentValid requested
    exact ⟨preserved.1, preserved.2.1⟩
  · intro leaf _ leafValid _
    exact geometric_nonempty hom original f leaf leafValid

end Cryptopals.SchoofSourceSplitInvariant
