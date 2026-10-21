import SchoofComponentInvariant

/-! A finite bound for component restarts, distinct from bit complexity.
Polynomial factors partition degree; a quadratic component has two y
signs. Hence a degree-d initial component admits at most 2d terminal
components and 4d-1 total attempts, including internal split nodes. -/
namespace Cryptopals.SchoofSplitComplexity

open Polynomial
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofComponentInvariant

variable {F : Type*} [Field F]

def weight (component : RuntimeComponent F) : Nat :=
  component.modulus.natDegree * if component.yRoot.isNone then 2 else 1

theorem weight_positive (original f : Polynomial F) (component : RuntimeComponent F)
    (valid : Valid original f component) : 0 < weight component := by
  have positive := valid.positive
  cases selected : component.yRoot <;> simp only [weight, selected, Option.isNone_none,
    Option.isNone_some, Bool.false_eq_true, ↓reduceIte, Nat.mul_one]
  · omega
  · exact valid.positive

theorem factor_weight_conserved (left right : Polynomial F)
    (yRoot : Option (Polynomial F)) (leftNonzero : left ≠ 0) (rightNonzero : right ≠ 0) :
    weight ⟨left, yRoot⟩ + weight ⟨right, yRoot⟩ = weight ⟨left * right, yRoot⟩ := by
  simp only [weight, Polynomial.natDegree_mul leftNonzero rightNonzero, Nat.add_mul]

theorem sign_weight_conserved (modulus root : Polynomial F) :
    weight ⟨modulus, some root⟩ + weight ⟨modulus, some (-root)⟩ =
      weight ⟨modulus, none⟩ := by
  simp only [weight, Option.isNone_none, Option.isNone_some, Bool.false_eq_true,
    ↓reduceIte, Nat.mul_one]
  omega

/-- The literal factor-array constructor has the required conservation
law, using its existing nonconstant/trimmed coefficient guards. -/
theorem factor_arrays_weight_conserved (f : Polynomial F)
    (parent left right : List F) (yRoot : Option (Polynomial F))
    (factorCertificate : Cryptopals.SchoofTorsionRing.fromCoefficients parent =
      Cryptopals.SchoofTorsionRing.fromCoefficients left *
        Cryptopals.SchoofTorsionRing.fromCoefficients right)
    (leftLong : 1 < left.length) (rightLong : 1 < right.length)
    (leftTop : left.getLast (by intro empty; simp [empty] at leftLong) ≠ 0)
    (rightTop : right.getLast (by intro empty; simp [empty] at rightLong) ≠ 0) :
    let children := RuntimeSplit.ofFactorArrays f parent left right yRoot
      factorCertificate leftLong rightLong leftTop rightTop
    weight children.left + weight children.right =
      weight ⟨Cryptopals.SchoofTorsionRing.fromCoefficients parent, yRoot⟩ := by
  change weight ⟨Cryptopals.SchoofTorsionRing.fromCoefficients left, yRoot⟩ +
      weight ⟨Cryptopals.SchoofTorsionRing.fromCoefficients right, yRoot⟩ = _
  rw [factorCertificate]
  apply factor_weight_conserved
  · intro zero
    have positive := positive_degree_of_trimmed_array left leftLong leftTop
    simp only [zero, Polynomial.natDegree_zero, lt_self_iff_false] at positive
  · intro zero
    have positive := positive_degree_of_trimmed_array right rightLong rightTop
    simp only [zero, Polynomial.natDegree_zero, lt_self_iff_false] at positive

theorem signed_root_weight_conserved (modulus u v f inverse quotient : Polynomial F)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    let children := RuntimeSplit.ofSignedRoot modulus u v f inverse quotient normZero certificate
    weight children.left + weight children.right = weight ⟨modulus, none⟩ :=
  sign_weight_conserved modulus (((-u) * inverse) %ₘ modulus)

noncomputable def attempts (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F, RuntimeAttempt f component)
    (component : RuntimeComponent F) : Nat :=
  match attempt component with
  | .failed => 1
  | .result _ => 1
  | .split children => 1 + attempts f attempt children.left + attempts f attempt children.right
termination_by component.rank
decreasing_by
  · exact children.leftSmaller
  · exact children.rightSmaller

/-- A positive degree/sign weight is conserved by both source split modes.
All attempts, including unsuccessful parent scans, fit this finite bound. -/
theorem attempts_le_twice_weight_sub_one (original f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F, RuntimeAttempt f component)
    (splitInvariant : ∀ component children, Valid original f component →
      attempt component = RuntimeAttempt.split children →
        Valid original f children.left ∧ Valid original f children.right ∧
          weight children.left + weight children.right = weight component)
    (component : RuntimeComponent F) (valid : Valid original f component) :
    attempts f attempt component ≤ 2 * weight component - 1 := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
    have positive := weight_positive original f component valid
    cases hstep : attempt component with
    | failed =>
      rw [attempts, hstep]
      dsimp only
      omega
    | result residue =>
      rw [attempts, hstep]
      dsimp only
      omega
    | split children =>
      obtain ⟨leftValid, rightValid, conserved⟩ := splitInvariant component children valid hstep
      have leftBound := ih children.left children.leftSmaller leftValid
      have rightBound := ih children.right children.rightSmaller rightValid
      have leftPositive := weight_positive original f children.left leftValid
      have rightPositive := weight_positive original f children.right rightValid
      rw [attempts, hstep]
      dsimp only
      omega

theorem initial_attempts_le_four_degree_sub_one (original f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F, RuntimeAttempt f component)
    (splitInvariant : ∀ component children, Valid original f component →
      attempt component = RuntimeAttempt.split children →
        Valid original f children.left ∧ Valid original f children.right ∧
          weight children.left + weight children.right = weight component)
    (monic : original.Monic) (positive : 0 < original.natDegree) :
    attempts f attempt ⟨original, none⟩ ≤ 4 * original.natDegree - 1 := by
  have bound := attempts_le_twice_weight_sub_one original f attempt splitInvariant
    ⟨original, none⟩ (initial_valid original f monic positive)
  have weightEq : 2 * weight (⟨original, none⟩ : RuntimeComponent F) =
      4 * original.natDegree := by
    simp only [weight, Option.isNone_none, ↓reduceIte]
    omega
  simpa only [weightEq] using bound

end Cryptopals.SchoofSplitComplexity
