import SchoofComponentSplit
import SchoofIntBridge
import SchoofIntegerCertificate
import SchoofInverseBridge
import SchoofSplitExtension

/-! A well-founded measure for polynomial-factor and signed-y splitting. -/
namespace Cryptopals.SchoofSplitTermination

universe u

variable {F : Type u} [Field F]

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate

/-- A trimmed low-first host array of length at least two has positive
    polynomial degree. This is the meaning of the hosts' length guard. -/
theorem positive_degree_of_trimmed_array (values : List F)
    (long : 1 < values.length)
    (lastNonzero : values.getLast (by intro empty; simp [empty] at long) ≠ 0) :
    0 < (fromCoefficients values).natDegree := by
  have within : values.length - 1 < values.length := by omega
  have coefficientNonzero :
      (fromCoefficients values).coeff (values.length - 1) ≠ 0 := by
    rw [fromCoefficients_coeff_in_range values _ within]
    simpa [List.getLast_eq_getElem] using lastNonzero
  have degreeBound := Polynomial.le_natDegree_of_ne_zero coefficientNonzero
  omega

structure Shape (F : Type*) [Semiring F] where
  modulus : Polynomial F
  quadratic : Bool

def rank (shape : Shape F) : Nat :=
  2 * shape.modulus.natDegree + if shape.quadratic then 1 else 0

/-- Both host split modes: a proper polynomial factor or one of two y signs. -/
inductive Child : Shape F → Shape F → Prop where
  | leftFactor (left right : Polynomial F) (quadratic : Bool)
      (leftNonzero : left ≠ 0) (rightNonzero : right ≠ 0)
      (leftPositive : 0 < left.natDegree)
      (rightPositive : 0 < right.natDegree) :
      Child ⟨left, quadratic⟩ ⟨left * right, quadratic⟩
  | rightFactor (left right : Polynomial F) (quadratic : Bool)
      (leftNonzero : left ≠ 0) (rightNonzero : right ≠ 0)
      (leftPositive : 0 < left.natDegree)
      (rightPositive : 0 < right.natDegree) :
      Child ⟨right, quadratic⟩ ⟨left * right, quadratic⟩
  | sign (modulus : Polynomial F) :
      Child ⟨modulus, false⟩ ⟨modulus, true⟩

/-- The hosts' checked factor reconstruction and trimmed-child guards yield
    precisely the two polynomial children allowed by the split relation. -/
theorem factor_children_of_trimmed_arrays
    (parent left right : List F) (quadratic : Bool)
    (factorCertificate : fromCoefficients parent =
      fromCoefficients left * fromCoefficients right)
    (leftLong : 1 < left.length) (rightLong : 1 < right.length)
    (leftTop : left.getLast (by intro empty; simp [empty] at leftLong) ≠ 0)
    (rightTop : right.getLast (by intro empty; simp [empty] at rightLong) ≠ 0) :
    Child ⟨fromCoefficients left, quadratic⟩
      ⟨fromCoefficients parent, quadratic⟩ ∧
    Child ⟨fromCoefficients right, quadratic⟩
      ⟨fromCoefficients parent, quadratic⟩ := by
  have leftPositive := positive_degree_of_trimmed_array left leftLong leftTop
  have rightPositive := positive_degree_of_trimmed_array right rightLong rightTop
  have leftNonzero : fromCoefficients left ≠ 0 := by
    intro zero
    simp [zero] at leftPositive
  have rightNonzero : fromCoefficients right ≠ 0 := by
    intro zero
    simp [zero] at rightPositive
  constructor
  · simpa only [factorCertificate] using
      (Child.leftFactor (fromCoefficients left) (fromCoefficients right)
        quadratic leftNonzero rightNonzero leftPositive rightPositive)
  · simpa only [factorCertificate] using
      (Child.rightFactor (fromCoefficients left) (fromCoefficients right)
        quadratic leftNonzero rightNonzero leftPositive rightPositive)

theorem child_rank_lt {child parent : Shape F} (step : Child child parent) :
    rank child < rank parent := by
  cases step with
  | leftFactor left right quadratic leftNonzero rightNonzero _ rightPositive =>
      simp only [rank, Polynomial.natDegree_mul leftNonzero rightNonzero]
      omega
  | rightFactor left right quadratic leftNonzero rightNonzero leftPositive _ =>
      simp only [rank, Polynomial.natDegree_mul leftNonzero rightNonzero]
      omega
  | sign modulus =>
      simp [rank]

/-- Any recursive evaluator that follows these children terminates. -/
theorem child_wellFounded : WellFounded (Child (F := F)) := by
  exact Subrelation.wf (fun step => child_rank_lt step) (measure rank).wf

/-- A host-checked polynomial factor split gives the actual root a child
    whose rank is strictly smaller. This composes the array reconstruction,
    positive-degree guards, and algebraic root-coverage arguments. -/
theorem factor_step_preserves_root_and_decreases
    (parent left right : List F) (quadratic : Bool) (x : F)
    (factorCertificate : fromCoefficients parent =
      fromCoefficients left * fromCoefficients right)
    (leftLong : 1 < left.length) (rightLong : 1 < right.length)
    (leftTop : left.getLast (by intro empty; simp [empty] at leftLong) ≠ 0)
    (rightTop : right.getLast (by intro empty; simp [empty] at rightLong) ≠ 0)
    (root : (fromCoefficients parent).eval x = 0) :
    ((fromCoefficients left).eval x = 0 ∧
        rank ⟨fromCoefficients left, quadratic⟩ <
          rank ⟨fromCoefficients parent, quadratic⟩) ∨
      ((fromCoefficients right).eval x = 0 ∧
        rank ⟨fromCoefficients right, quadratic⟩ <
          rank ⟨fromCoefficients parent, quadratic⟩) := by
  have children := factor_children_of_trimmed_arrays parent left right
    quadratic factorCertificate leftLong rightLong leftTop rightTop
  rcases SchoofComponentSplit.certified_factor_children_cover
      (fromCoefficients parent) (fromCoefficients left)
      (fromCoefficients right) x factorCertificate root with
    leftRoot | rightRoot
  · exact Or.inl ⟨leftRoot, child_rank_lt children.1⟩
  · exact Or.inr ⟨rightRoot, child_rank_lt children.2⟩

/-- The checked sign split sends every curve point above the parent factor
    to one of two linear children, each one rank step below the quadratic
    parent. The sign value distinguishes the children even though `Shape`
    records only their common termination rank. -/
theorem sign_step_preserves_point_and_decreases
    (modulus u v f inverse quotient : Polynomial F) (x y : F)
    (root : modulus.eval x = 0) (curve : y ^ 2 = f.eval x)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    (y = (((-u) * inverse) %ₘ modulus).eval x ∨
      y = -(((-u) * inverse) %ₘ modulus).eval x) ∧
      rank ⟨modulus, false⟩ < rank ⟨modulus, true⟩ := by
  exact ⟨SchoofComponentSplit.signed_polynomial_roots_cover
      modulus u v f inverse quotient x y root curve normZero certificate,
    child_rank_lt (Child.sign modulus)⟩

/-- The semantic state of the two hosts' recursive component counter.
    `none` retains formal `y`; `some root` is the linear child with that
    chosen polynomial value. -/
structure RuntimeComponent (F : Type*) [Field F] where
  modulus : Polynomial F
  yRoot : Option (Polynomial F)

def RuntimeComponent.shape (component : RuntimeComponent F) : Shape F :=
  ⟨component.modulus, component.yRoot.isNone⟩

def RuntimeComponent.rank (component : RuntimeComponent F) : Nat :=
  SchoofSplitTermination.rank component.shape

/-- A point above the component's factor, including its chosen sign if the
    source has already projected to a linear child. -/
def RuntimeComponent.compatible (f : Polynomial F)
    (component : RuntimeComponent F) (x y : F) : Prop :=
  component.modulus.eval x = 0 ∧ y ^ 2 = f.eval x ∧
    match component.yRoot with
    | none => True
    | some root => root.eval x = y

/-- Compatibility over an extension field, where the geometric torsion
points live. The coefficient embedding is explicit. -/
def RuntimeComponent.compatibleOver {K : Type*} [Field K]
    (hom : F →+* K) (f : Polynomial F)
    (component : RuntimeComponent F) (x y : K) : Prop :=
  component.modulus.eval₂ hom x = 0 ∧ y ^ 2 = f.eval₂ hom x ∧
    match component.yRoot with
    | none => True
    | some root => root.eval₂ hom x = y

theorem RuntimeComponent.compatibleOver_id (f : Polynomial F)
    (component : RuntimeComponent F) (x y : F) :
    component.compatibleOver (RingHom.id F) f x y ↔ component.compatible f x y := by
  rfl

/-- A checked split has exactly the two recursive children returned by the
    hosts: both ranks fall, and every geometric parent point lies in a child.
    Rational-point coverage alone would be insufficient for Schoof. -/
structure RuntimeSplit (f : Polynomial F)
    (parent : RuntimeComponent F) where
  left : RuntimeComponent F
  right : RuntimeComponent F
  leftDivides : left.modulus ∣ parent.modulus
  rightDivides : right.modulus ∣ parent.modulus
  leftSmaller : left.rank < parent.rank
  rightSmaller : right.rank < parent.rank
  coversOver : ∀ {K : Type u} [Field K] (hom : F →+* K) (x y : K),
    parent.compatibleOver hom f x y →
      left.compatibleOver hom f x y ∨ right.compatibleOver hom f x y

/-- The original rational-point API is a consequence of geometric coverage. -/
theorem RuntimeSplit.covers {f : Polynomial F} {parent : RuntimeComponent F}
    (children : RuntimeSplit f parent) (x y : F)
    (compatible : parent.compatible f x y) :
    children.left.compatible f x y ∨ children.right.compatible f x y := by
  simpa only [RuntimeComponent.compatibleOver_id] using
    children.coversOver (RingHom.id F) x y compatible

/-- Construct the actual factor-child retry specification from the host's
    low-first factor reconstruction and trimmed-array degree guards. -/
noncomputable def RuntimeSplit.ofFactorArrays (f : Polynomial F)
    (parent left right : List F) (yRoot : Option (Polynomial F))
    (factorCertificate : fromCoefficients parent =
      fromCoefficients left * fromCoefficients right)
    (leftLong : 1 < left.length) (rightLong : 1 < right.length)
    (leftTop : left.getLast (by intro empty; simp [empty] at leftLong) ≠ 0)
    (rightTop : right.getLast (by intro empty; simp [empty] at rightLong) ≠ 0) :
    RuntimeSplit f ⟨fromCoefficients parent, yRoot⟩ := by
  let leftComponent : RuntimeComponent F := ⟨fromCoefficients left, yRoot⟩
  let rightComponent : RuntimeComponent F := ⟨fromCoefficients right, yRoot⟩
  have children := factor_children_of_trimmed_arrays parent left right
    yRoot.isNone factorCertificate leftLong rightLong leftTop rightTop
  refine ⟨leftComponent, rightComponent, ?_, ?_, ?_, ?_, ?_⟩
  · exact ⟨fromCoefficients right, factorCertificate⟩
  · refine ⟨fromCoefficients left, ?_⟩
    rw [factorCertificate]
    ring
  · exact child_rank_lt children.1
  · exact child_rank_lt children.2
  · intro K _ hom x y compatible
    rcases compatible with ⟨modulusRoot, curve, sign⟩
    rcases SchoofSplitExtension.factor_roots_cover hom
      (fromCoefficients parent) (fromCoefficients left)
      (fromCoefficients right) x factorCertificate modulusRoot with
      leftRoot | rightRoot
    · exact Or.inl ⟨leftRoot, curve, sign⟩
    · exact Or.inr ⟨rightRoot, curve, sign⟩

/-- The concrete integer-list factor reconstruction checked by both hosts
    yields a legal controller split. The top-cell premises are precisely the
    guards that the leading cells are nonzero modulo `p`. -/
noncomputable def RuntimeSplit.ofIntegerFactorArrays (p : Nat)
    [Fact (Nat.Prime p)] (f : Polynomial (ZMod p))
    (parent left right : List Int)
    (yRoot : Option (Polynomial (ZMod p)))
    (factorCertificate :
      SchoofIntBridge.multiplyIntegerLoops p left right = parent)
    (leftLong : 1 < left.length) (rightLong : 1 < right.length)
    (leftTop : ((left.getLast
      (by intro empty; simp [empty] at leftLong) : Int) : ZMod p) ≠ 0)
    (rightTop : ((right.getLast
      (by intro empty; simp [empty] at rightLong) : Int) : ZMod p) ≠ 0) :
    RuntimeSplit f
      ⟨fromCoefficients (SchoofIntBridge.castCoefficients p parent), yRoot⟩ := by
  have factorPolynomial := congrArg
    (fun values : List Int =>
      fromCoefficients (SchoofIntBridge.castCoefficients p values))
      factorCertificate
  rw [SchoofIntBridge.multiplyIntegerLoops_correct] at factorPolynomial
  have leftLongCast : 1 <
      (SchoofIntBridge.castCoefficients p left).length := by
    simpa [SchoofIntBridge.castCoefficients_length] using leftLong
  have rightLongCast : 1 <
      (SchoofIntBridge.castCoefficients p right).length := by
    simpa [SchoofIntBridge.castCoefficients_length] using rightLong
  have leftTopCast :
      (SchoofIntBridge.castCoefficients p left).getLast
        (by intro empty; simp [empty] at leftLongCast) ≠ 0 := by
    rw [SchoofIntBridge.castCoefficients_getLast]
    exact leftTop
  have rightTopCast :
      (SchoofIntBridge.castCoefficients p right).getLast
        (by intro empty; simp [empty] at rightLongCast) ≠ 0 := by
    rw [SchoofIntBridge.castCoefficients_getLast]
    exact rightTop
  exact RuntimeSplit.ofFactorArrays f
    (SchoofIntBridge.castCoefficients p parent)
    (SchoofIntBridge.castCoefficients p left)
    (SchoofIntBridge.castCoefficients p right)
    yRoot factorPolynomial.symm leftLongCast rightLongCast
    leftTopCast rightTopCast

/-- The proper-gcd branch is a checked recursive split, using the exact
    quotient array returned by the source-shaped divider. -/
noncomputable def RuntimeSplit.ofSourceGcdProperFactor (p : Nat)
    [Fact (Nat.Prime p)] (f : Polynomial (ZMod p))
    (norm parent : List Int)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentCanonical : normalizeFieldArray p parent = parent)
    (factorLong : 1 < (sourceMonicGcd p norm parent).length)
    (proper : (sourceMonicGcd p norm parent).length < parent.length) :
    RuntimeSplit f ⟨fromCoefficients (castCoefficients p parent), yRoot⟩ := by
  let factor := sourceMonicGcd p norm parent
  have nonempty : factor ≠ [] := by
    intro empty
    simp [factor, empty] at factorLong
  let certificate := sourceMonicGcd_proper_factor_certificate p norm parent
    parentCanonical factorLong proper
  let inverse := Classical.choose certificate
  have found := Classical.choose_spec certificate
  let inverseLaw := Classical.choose found.2
  have checked := Classical.choose_spec found.2
  let initial := factor.dropLast
  let lead := factor.getLast nonempty
  let quotient := (sourceDivisionResult p initial parent lead inverse inverseLaw).1
  have reconstruction : multiplyIntegerLoops p factor quotient = parent :=
    checked.2.2.1
  have quotientLong : 1 < quotient.length := checked.2.2.2.1
  have quotientTop :
      ((quotient.getLast checked.2.2.2.2.choose : Int) : ZMod p) ≠ 0 :=
    checked.2.2.2.2.choose_spec
  have factorTop : ((factor.getLast nonempty : Int) : ZMod p) ≠ 0 := by
    have canonical : normalizeFieldArray p factor = factor :=
      sourceMonicGcd_canonical p norm parent
    have h := normalizeFieldArray_lead_nonzero p factor
      (by rw [canonical]; exact nonempty)
    simpa only [canonical] using h
  exact RuntimeSplit.ofIntegerFactorArrays p f parent factor quotient yRoot
    reconstruction factorLong quotientLong factorTop quotientTop

/-- The actual `common != [1]` and `common != modulus` source decisions,
    on a canonical monic parent, automatically satisfy every factor-child
    certificate and yield a terminating covered split. -/
noncomputable def RuntimeSplit.ofSourceGcdProperDecision (p : Nat)
    [Fact (Nat.Prime p)] (f : Polynomial (ZMod p))
    (norm parent : List Int)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentCanonical : normalizeFieldArray p parent = parent)
    (parentMonic : (fromCoefficients (castCoefficients p parent)).Monic)
    (nonunit : sourceMonicGcd p norm parent ≠ [1])
    (proper : sourceMonicGcd p norm parent ≠ parent) :
    RuntimeSplit f ⟨fromCoefficients (castCoefficients p parent), yRoot⟩ :=
  RuntimeSplit.ofSourceGcdProperFactor p f norm parent yRoot parentCanonical
    (sourceMonicGcd_nonunit_long p norm parent parentMonic.ne_zero nonunit)
    (sourceMonicGcd_proper_length p norm parent parentCanonical
      parentMonic proper)

/-- The modeled gcd branch has exactly the source's three meaningful
    outcomes: a unit test, a certified proper factor split, or an empty norm
    on the whole-modulus branch. The norm bound is the reducer's degree guard. -/
theorem sourceGcdBranch_trichotomy (p : Nat)
    [Fact (Nat.Prime p)] (f : Polynomial (ZMod p))
    (norm parent : List Int)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentCanonical : normalizeFieldArray p parent = parent)
    (normCanonical : normalizeFieldArray p norm = norm)
    (parentMonic : (fromCoefficients (castCoefficients p parent)).Monic)
    (normShort : norm.length < parent.length) :
    sourceMonicGcd p norm parent = [1] ∨
      Nonempty (RuntimeSplit f
        ⟨fromCoefficients (castCoefficients p parent), yRoot⟩) ∨
      norm = [] := by
  by_cases unit : sourceMonicGcd p norm parent = [1]
  · exact Or.inl unit
  · by_cases proper : sourceMonicGcd p norm parent ≠ parent
    · exact Or.inr (Or.inl ⟨RuntimeSplit.ofSourceGcdProperDecision p
        f norm parent yRoot parentCanonical parentMonic unit proper⟩)
    · right
      right
      apply sourceMonicGcd_whole_forces_norm_empty p norm parent
        parentCanonical normCanonical
      · intro empty
        apply parentMonic.ne_zero
        rw [empty]
        rfl
      · exact normShort
      · exact not_not.mp proper

/-- Construct the two signed linear children from the host's reduced root
    and checked inverse after the entire norm vanishes modulo the factor. -/
noncomputable def RuntimeSplit.ofSignedRoot (modulus u v f inverse quotient : Polynomial F)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    RuntimeSplit f ⟨modulus, none⟩ := by
  let rootPolynomial := ((-u) * inverse) %ₘ modulus
  let positive : RuntimeComponent F := ⟨modulus, some rootPolynomial⟩
  let negative : RuntimeComponent F := ⟨modulus, some (-rootPolynomial)⟩
  refine ⟨positive, negative, ?_, ?_, ?_, ?_, ?_⟩
  · exact dvd_refl _
  · exact dvd_refl _
  · exact child_rank_lt (Child.sign modulus)
  · exact child_rank_lt (Child.sign modulus)
  · intro K _ hom x y compatible
    rcases compatible with ⟨modulusRoot, curve, _⟩
    rcases SchoofSplitExtension.signed_roots_cover hom
      modulus u v f inverse quotient x y modulusRoot curve
        normZero certificate with selected | opposite
    · exact Or.inl ⟨modulusRoot, curve, selected.symm⟩
    · right
      refine ⟨modulusRoot, curve, ?_⟩
      change (-rootPolynomial).eval₂ hom x = y
      simpa only [Polynomial.eval₂_neg] using opposite.symm

/-- The Python host's zero reduced norm and accepted inverse of the
    y-coefficient construct its two signed linear children. -/
noncomputable def RuntimeSplit.ofPythonIntegerSignedRoot (p : Nat)
    [Fact (Nat.Prime p)] (initial u v f inverse : List Int)
    (normZero :
      SchoofIntegerCertificate.pythonReducedNorm p initial 1 1 u v f = [])
    (inverseOne :
      (SchoofIntBridge.sourceDivisionResult p initial
        (SchoofIntBridge.multiplyIntegerLoops p v inverse)
        1 1 (by simp)).2 = [1]) :
    RuntimeSplit (fromCoefficients (SchoofIntBridge.castCoefficients p f))
      ⟨fromCoefficients
        (SchoofIntBridge.castCoefficients p (initial ++ [1])), none⟩ := by
  have normMeaning := SchoofIntegerCertificate.pythonReducedNorm_correct
    p initial u v f 1 1 (by simp)
  have normPolynomialZero :
      ((fromCoefficients (SchoofIntBridge.castCoefficients p u)) ^ 2 -
        (fromCoefficients (SchoofIntBridge.castCoefficients p v)) ^ 2 *
          fromCoefficients (SchoofIntBridge.castCoefficients p f)) %ₘ
        fromCoefficients
          (SchoofIntBridge.castCoefficients p (initial ++ [1])) = 0 := by
    simpa [normZero, SchoofIntBridge.castCoefficients,
      fromCoefficients_empty,
      SchoofIntegerCertificate.integerNorm_correct,
      SchoofIntBridge.normalized_polynomial_is_scaled] using normMeaning.symm
  have inverseCertificate :=
    SchoofIntBridge.sourceDivisionResult_inverse_certificate
      p initial v inverse 1 1 (by simp) inverseOne
  exact RuntimeSplit.ofSignedRoot
    (fromCoefficients (SchoofIntBridge.castCoefficients p (initial ++ [1])))
    (fromCoefficients (SchoofIntBridge.castCoefficients p u))
    (fromCoefficients (SchoofIntBridge.castCoefficients p v))
    (fromCoefficients (SchoofIntBridge.castCoefficients p f))
    (fromCoefficients (SchoofIntBridge.castCoefficients p inverse))
    (fromCoefficients (SchoofIntBridge.castCoefficients p
      (SchoofIntBridge.sourceDivisionResult p initial
        (SchoofIntBridge.multiplyIntegerLoops p v inverse)
        1 1 (by simp)).1))
    normPolynomialZero inverseCertificate

/-- The C# reducer has its own source-shaped norm path; its zero result and
    the same accepted inverse check give the identical signed split. -/
noncomputable def RuntimeSplit.ofCsharpIntegerSignedRoot (p : Nat)
    [Fact (Nat.Prime p)] (initial u v f inverse : List Int)
    (normZero :
      SchoofIntegerCertificate.csharpReducedNorm p initial 1 1 u v f = [])
    (inverseOne :
      (SchoofIntBridge.sourceDivisionResult p initial
        (SchoofIntBridge.multiplyIntegerLoops p v inverse)
        1 1 (by simp)).2 = [1]) :
    RuntimeSplit (fromCoefficients (SchoofIntBridge.castCoefficients p f))
      ⟨fromCoefficients
        (SchoofIntBridge.castCoefficients p (initial ++ [1])), none⟩ := by
  have normMeaning := SchoofIntegerCertificate.csharpReducedNorm_correct
    p initial u v f 1 1 (by simp)
  have normPolynomialZero :
      ((fromCoefficients (SchoofIntBridge.castCoefficients p u)) ^ 2 -
        (fromCoefficients (SchoofIntBridge.castCoefficients p v)) ^ 2 *
          fromCoefficients (SchoofIntBridge.castCoefficients p f)) %ₘ
        fromCoefficients
          (SchoofIntBridge.castCoefficients p (initial ++ [1])) = 0 := by
    simpa [normZero, SchoofIntBridge.castCoefficients,
      fromCoefficients_empty,
      SchoofIntegerCertificate.integerNorm_correct,
      SchoofIntBridge.normalized_polynomial_is_scaled] using normMeaning.symm
  have inverseCertificate :=
    SchoofIntBridge.sourceDivisionResult_inverse_certificate
      p initial v inverse 1 1 (by simp) inverseOne
  exact RuntimeSplit.ofSignedRoot
    (fromCoefficients (SchoofIntBridge.castCoefficients p (initial ++ [1])))
    (fromCoefficients (SchoofIntBridge.castCoefficients p u))
    (fromCoefficients (SchoofIntBridge.castCoefficients p v))
    (fromCoefficients (SchoofIntBridge.castCoefficients p f))
    (fromCoefficients (SchoofIntBridge.castCoefficients p inverse))
    (fromCoefficients (SchoofIntBridge.castCoefficients p
      (SchoofIntBridge.sourceDivisionResult p initial
        (SchoofIntBridge.multiplyIntegerLoops p v inverse)
        1 1 (by simp)).1))
    normPolynomialZero inverseCertificate

/-- The first Python signed child carries exactly the polynomial denoted by
    the array that the host constructs with negation, multiplication, and
    reduction; the second child carries its negation. -/
theorem RuntimeSplit.pythonIntegerSignedRoot_children (p : Nat)
    [Fact (Nat.Prime p)] (initial u v f inverse : List Int)
    (normZero :
      SchoofIntegerCertificate.pythonReducedNorm p initial 1 1 u v f = [])
    (inverseOne :
      (SchoofIntBridge.sourceDivisionResult p initial
        (SchoofIntBridge.multiplyIntegerLoops p v inverse)
        1 1 (by simp)).2 = [1]) :
    (RuntimeSplit.ofPythonIntegerSignedRoot p initial u v f inverse
      normZero inverseOne).left.yRoot =
        some (fromCoefficients (SchoofIntBridge.castCoefficients p
          (SchoofIntegerCertificate.pythonSignedRoot p initial u inverse))) ∧
    (RuntimeSplit.ofPythonIntegerSignedRoot p initial u v f inverse
      normZero inverseOne).right.yRoot =
        some (-fromCoefficients (SchoofIntBridge.castCoefficients p
          (SchoofIntegerCertificate.pythonSignedRoot p initial u inverse))) := by
  rw [SchoofIntegerCertificate.pythonSignedRoot_correct]
  exact ⟨rfl, rfl⟩

/-- The C# `PMul(Neg(u), inverse)` child arrays have the same interpretation. -/
theorem RuntimeSplit.csharpIntegerSignedRoot_children (p : Nat)
    [Fact (Nat.Prime p)] (initial u v f inverse : List Int)
    (normZero :
      SchoofIntegerCertificate.csharpReducedNorm p initial 1 1 u v f = [])
    (inverseOne :
      (SchoofIntBridge.sourceDivisionResult p initial
        (SchoofIntBridge.multiplyIntegerLoops p v inverse)
        1 1 (by simp)).2 = [1]) :
    (RuntimeSplit.ofCsharpIntegerSignedRoot p initial u v f inverse
      normZero inverseOne).left.yRoot =
        some (fromCoefficients (SchoofIntBridge.castCoefficients p
          (SchoofIntegerCertificate.csharpSignedRoot p initial u inverse))) ∧
    (RuntimeSplit.ofCsharpIntegerSignedRoot p initial u v f inverse
      normZero inverseOne).right.yRoot =
        some (-fromCoefficients (SchoofIntBridge.castCoefficients p
          (SchoofIntegerCertificate.csharpSignedRoot p initial u inverse))) := by
  rw [SchoofIntegerCertificate.csharpSignedRoot_correct]
  exact ⟨rfl, rfl⟩

/-- A source-shaped attempt finishes with a residue, returns no result, or
    requests a checked factor/sign split. Literal exception paths must still
    refine to the certified split constructor. -/
inductive RuntimeAttempt (f : Polynomial F)
    (parent : RuntimeComponent F) where
  | failed
  | result (residue : Nat)
  | split (children : RuntimeSplit f parent)

/-- Restart the whole scan on both children and accept only a shared result,
    exactly as the Python set and C# `Distinct` branch do. Checked rank drops
    make every recursive call well-founded. -/
noncomputable def retryTrace (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt f component)
    (component : RuntimeComponent F) : Option Nat :=
  match attempt component with
  | .failed => none
  | .result residue => some residue
  | .split children =>
      let leftResult := retryTrace f attempt children.left
      let rightResult := retryTrace f attempt children.right
      if leftResult = rightResult then leftResult else none
termination_by component.rank
decreasing_by
  · exact children.leftSmaller
  · exact children.rightSmaller

/-- If no reached scan fails and each result has the same mathematically
    determined residue, the recursive controller returns that residue. -/
theorem retryTrace_eq_of_leaf_constant (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt f component)
    (expected : Nat)
    (noFailure : ∀ component,
      attempt component ≠ RuntimeAttempt.failed)
    (leafConstant : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
        residue = expected)
    (component : RuntimeComponent F) :
    retryTrace f attempt component = some expected := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
      classical
      cases hstep : attempt component with
      | failed => exact (noFailure component hstep).elim
      | result residue =>
          have residueEq := leafConstant component residue hstep
          rw [retryTrace]
          simp only [hstep, residueEq]
      | split children =>
          have leftEq := ih children.left children.leftSmaller
          have rightEq := ih children.right children.rightSmaller
          rw [retryTrace]
          simp [hstep, leftEq, rightEq]

private theorem shared_result_children (left right : Option Nat) (residue : Nat)
    (shared : (if left = right then left else none) = some residue) :
    left = some residue ∧ right = some residue := by
  by_cases equal : left = right
  · simp only [equal, ↓reduceIte] at shared
    exact ⟨equal.trans shared, shared⟩
  · simp [equal] at shared

/-- A split succeeds with a residue exactly when both restarted children
    return that same residue. In particular, missing or conflicting child
    results cannot silently pass through the parent. -/
theorem retryTrace_split_iff (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt f component)
    (component : RuntimeComponent F) (children : RuntimeSplit f component)
    (residue : Nat)
    (split : attempt component = RuntimeAttempt.split children) :
    retryTrace f attempt component = some residue ↔
      retryTrace f attempt children.left = some residue ∧
        retryTrace f attempt children.right = some residue := by
  rw [retryTrace, split]
  constructor
  · exact shared_result_children _ _ residue
  · rintro ⟨left, right⟩
    simp [left, right]

/-- Any residue accepted by the recursive controller is correct for every
    compatible curve point, provided terminal scans are correct there. The
    proof follows the same child chosen by factor/root or sign coverage. -/
theorem retryTrace_sound (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt f component)
    (trueTrace : F → F → Nat)
    (leafCorrect : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
        ∀ x y, component.compatible f x y →
          residue = trueTrace x y)
    (component : RuntimeComponent F) :
    ∀ residue x y,
      retryTrace f attempt component = some residue →
      component.compatible f x y → residue = trueTrace x y := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
      intro residue x y returned compatible
      cases hstep : attempt component with
      | failed => simp [retryTrace, hstep] at returned
      | result answer =>
          rw [retryTrace, hstep] at returned
          have answerEq : answer = residue := Option.some.inj returned
          exact answerEq.symm.trans
            (leafCorrect component answer hstep x y compatible)
      | split children =>
          rw [retryTrace, hstep] at returned
          obtain ⟨leftResult, rightResult⟩ :=
            shared_result_children _ _ residue returned
          rcases children.covers x y compatible with leftPoint | rightPoint
          · exact ih children.left children.leftSmaller
              residue x y leftResult leftPoint
          · exact ih children.right children.rightSmaller
              residue x y rightResult rightPoint

/-- Every nonzero reduced quadratic pair with zero norm has a proper factor or signed-root split. -/
theorem zeroNormQuadratic_has_split (p : Nat)
    [Fact (Nat.Prime p)]
    (parent u v f norm : List Int)
    (parentCanonical : normalizeFieldArray p parent = parent)
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (parentMonic : (fromCoefficients (castCoefficients p parent)).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p parent)))
    (uShort : u.length < parent.length)
    (vShort : v.length < parent.length)
    (pairNonzero : u ≠ [] ∨ v ≠ [])
    (normMeaning : fromCoefficients (castCoefficients p norm) =
      ((fromCoefficients (castCoefficients p u)) ^ 2 -
        (fromCoefficients (castCoefficients p v)) ^ 2 *
          fromCoefficients (castCoefficients p f)) %ₘ
        fromCoefficients (castCoefficients p parent))
    (normZero : norm = []) :
    Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p parent), none⟩) := by
  let modulus := fromCoefficients (castCoefficients p parent)
  let up := fromCoefficients (castCoefficients p u)
  let vp := fromCoefficients (castCoefficients p v)
  let fp := fromCoefficients (castCoefficients p f)
  have zeroNorm : (up ^ 2 - vp ^ 2 * fp) %ₘ modulus = 0 := by
    rw [normZero] at normMeaning
    simpa [modulus, up, vp, fp, castCoefficients, fromCoefficients_empty]
      using normMeaning.symm
  by_cases unit : sourceMonicGcd p v parent = [1]
  · obtain ⟨inverse, quotient, certificate⟩ :=
      sourceMonicGcd_one_has_bezout p v parent unit
    exact ⟨RuntimeSplit.ofSignedRoot modulus up vp fp inverse quotient
      zeroNorm certificate⟩
  · by_cases proper : sourceMonicGcd p v parent ≠ parent
    · exact ⟨RuntimeSplit.ofSourceGcdProperDecision p fp v parent none
        parentCanonical parentMonic unit proper⟩
    · have zeroPair :=
        SchoofIntegerCertificate.zero_norm_whole_y_forces_zero_pair p
          parent u v f norm parentCanonical uCanonical vCanonical
          parentMonic parentSquarefree uShort vShort normMeaning normZero
          (not_not.mp proper)
      rcases pairNonzero with hu | hv
      · exact False.elim (hu zeroPair.1)
      · exact False.elim (hv zeroPair.2)

/-- For a canonical squarefree quadratic component, every reduced pair is
    zero, a unit at the norm test, or admits a checked factor/sign split.
    This closes the algebraic decision tree of the modeled controller. -/
theorem quadraticPair_decision (p : Nat)
    [Fact (Nat.Prime p)]
    (parent u v f norm : List Int)
    (parentCanonical : normalizeFieldArray p parent = parent)
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (normCanonical : normalizeFieldArray p norm = norm)
    (parentMonic : (fromCoefficients (castCoefficients p parent)).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p parent)))
    (uShort : u.length < parent.length)
    (vShort : v.length < parent.length)
    (normShort : norm.length < parent.length)
    (normMeaning : fromCoefficients (castCoefficients p norm) =
      ((fromCoefficients (castCoefficients p u)) ^ 2 -
        (fromCoefficients (castCoefficients p v)) ^ 2 *
          fromCoefficients (castCoefficients p f)) %ₘ
        fromCoefficients (castCoefficients p parent)) :
    (u = [] ∧ v = []) ∨ sourceMonicGcd p norm parent = [1] ∨
      Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
        ⟨fromCoefficients (castCoefficients p parent), none⟩) := by
  by_cases zeroPair : u = [] ∧ v = []
  · exact Or.inl zeroPair
  · right
    rcases sourceGcdBranch_trichotomy p
        (fromCoefficients (castCoefficients p f)) norm parent none
        parentCanonical normCanonical parentMonic normShort with unit | splitOrZero
    · exact Or.inl unit
    · rcases splitOrZero with split | normZero
      · exact Or.inr split
      · have nonzeroPair : u ≠ [] ∨ v ≠ [] := by
          simpa only [not_and_or] using zeroPair
        exact Or.inr (zeroNormQuadratic_has_split p parent u v f norm
          parentCanonical uCanonical vCanonical parentMonic parentSquarefree
          uShort vShort nonzeroPair normMeaning normZero)

/-- Python’s nested norm and C#’s independently modeled norm satisfy the complete quadratic decision. -/
theorem pythonQuadraticPair_decision (p : Nat)
    [Fact (Nat.Prime p)]
    (initial u v f : List Int)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (parentMonic : (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (uBound : u.length ≤ initial.length)
    (vBound : v.length ≤ initial.length) :
    let norm := pythonReducedNorm p initial 1 1 u v f
    (u = [] ∧ v = []) ∨ sourceMonicGcd p norm (initial ++ [1]) = [1] ∨
      Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
        ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩) := by
  apply quadraticPair_decision p (initial ++ [1]) u v f
    (pythonReducedNorm p initial 1 1 u v f)
    parentCanonical uCanonical vCanonical
    (pythonReducedNorm_canonical p initial u v f 1 1)
    parentMonic parentSquarefree
  · simp only [List.length_append, List.length_singleton]
    omega
  · simp only [List.length_append, List.length_singleton]
    omega
  · exact pythonReducedNorm_short p initial u v f 1 1
  · rw [pythonReducedNorm_correct p initial u v f 1 1 (by simp),
      integerNorm_correct]
    simp [normalized_polynomial_is_scaled]

theorem csharpQuadraticPair_decision (p : Nat)
    [Fact (Nat.Prime p)]
    (initial u v f : List Int)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (parentMonic : (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic)
    (parentSquarefree : Squarefree (fromCoefficients (castCoefficients p (initial ++ [1]))))
    (uBound : u.length ≤ initial.length)
    (vBound : v.length ≤ initial.length) :
    let norm := csharpReducedNorm p initial 1 1 u v f
    (u = [] ∧ v = []) ∨ sourceMonicGcd p norm (initial ++ [1]) = [1] ∨
      Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
        ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩) := by
  apply quadraticPair_decision p (initial ++ [1]) u v f
    (csharpReducedNorm p initial 1 1 u v f)
    parentCanonical uCanonical vCanonical
    (csharpReducedNorm_canonical p initial u v f 1 1)
    parentMonic parentSquarefree
  · simp only [List.length_append, List.length_singleton]
    omega
  · simp only [List.length_append, List.length_singleton]
    omega
  · exact csharpReducedNorm_short p initial u v f 1 1
  · rw [csharpReducedNorm_correct p initial u v f 1 1 (by simp),
      integerNorm_correct]
    simp [normalized_polynomial_is_scaled]

/-- In the Python zero-norm, unit-y branch, the source-shaped extended-
    Euclid loop passes both literal inverse checks and supplies the signed
    recursive children. -/
theorem pythonSourceUnitY_has_checked_split (p : Nat)
    [Fact (Nat.Prime p)] (initial u v f : List Int)
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (vCanonical : normalizeFieldArray p v = v)
    (normZero : pythonReducedNorm p initial 1 1 u v f = [])
    (unit : sourceMonicGcd p v (initial ++ [1]) = [1]) :
    Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩) := by
  obtain ⟨finalC, lead, inverseLead, _, checkOne, _⟩ :=
    SchoofInverseBridge.source_inverse_mod_checked p initial v positive
      parentCanonical vCanonical unit
  let inverse := (sourceDivisionResult p initial
    (multiplyIntegerLoops p finalC [inverseLead]) 1 1 (by simp)).2
  exact ⟨RuntimeSplit.ofPythonIntegerSignedRoot p initial u v f inverse
    normZero checkOne⟩

/-- The independently modeled C# zero-norm, unit-y branch obtains the same
    checked source inverse and covered signed children. -/
theorem csharpSourceUnitY_has_checked_split (p : Nat)
    [Fact (Nat.Prime p)] (initial u v f : List Int)
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (vCanonical : normalizeFieldArray p v = v)
    (normZero : csharpReducedNorm p initial 1 1 u v f = [])
    (unit : sourceMonicGcd p v (initial ++ [1]) = [1]) :
    Nonempty (RuntimeSplit (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩) := by
  obtain ⟨finalC, lead, inverseLead, _, checkOne, _⟩ :=
    SchoofInverseBridge.source_inverse_mod_checked p initial v positive
      parentCanonical vCanonical unit
  let inverse := (sourceDivisionResult p initial
    (multiplyIntegerLoops p finalC [inverseLead]) 1 1 (by simp)).2
  exact ⟨RuntimeSplit.ofCsharpIntegerSignedRoot p initial u v f inverse
    normZero checkOne⟩

end Cryptopals.SchoofSplitTermination
