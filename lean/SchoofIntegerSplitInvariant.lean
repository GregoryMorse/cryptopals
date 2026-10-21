import SchoofSourceSplitInvariant

/-! Lift the generic split invariants to the hosts' literal integer-array
constructors: source gcd, checked quotient, and reduced signed roots. -/
namespace Cryptopals.SchoofIntegerSplitInvariant

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofSplitComplexity
open Cryptopals.SchoofSourceSplitInvariant

def Preserved {F : Type*} [Field F] (original f : Polynomial F)
    {parent : RuntimeComponent F} (children : RuntimeSplit f parent) : Prop :=
  Valid original f children.left ∧ Valid original f children.right ∧
    weight children.left + weight children.right = weight parent

theorem integer_factor_arrays_preserved (p : Nat) [Fact (Nat.Prime p)]
    (original f : Polynomial (ZMod p)) (parent left right : List Int)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentValid : Valid original f ⟨fromCoefficients (castCoefficients p parent), yRoot⟩)
    (factorCertificate : multiplyIntegerLoops p left right = parent)
    (leftMonic : (fromCoefficients (castCoefficients p left)).Monic)
    (leftLong : 1 < left.length) (rightLong : 1 < right.length)
    (leftTop : ((left.getLast (by intro empty; simp [empty] at leftLong) : Int) : ZMod p) ≠ 0)
    (rightTop : ((right.getLast (by intro empty; simp [empty] at rightLong) : Int) : ZMod p) ≠ 0) :
    Preserved original f (RuntimeSplit.ofIntegerFactorArrays p f parent left right yRoot
      factorCertificate leftLong rightLong leftTop rightTop) := by
  have polynomial := congrArg
    (fun values : List Int => fromCoefficients (castCoefficients p values)) factorCertificate
  rw [multiplyIntegerLoops_correct] at polynomial
  have leftLongCast : 1 < (castCoefficients p left).length := by
    simpa only [castCoefficients_length] using leftLong
  have rightLongCast : 1 < (castCoefficients p right).length := by
    simpa only [castCoefficients_length] using rightLong
  have leftTopCast : (castCoefficients p left).getLast
      (by intro empty; simp [empty] at leftLongCast) ≠ 0 := by
    rw [castCoefficients_getLast]
    exact leftTop
  have rightTopCast : (castCoefficients p right).getLast
      (by intro empty; simp [empty] at rightLongCast) ≠ 0 := by
    rw [castCoefficients_getLast]
    exact rightTop
  exact factor_arrays_invariant original f (castCoefficients p parent)
    (castCoefficients p left) (castCoefficients p right) yRoot parentValid polynomial.symm
    leftMonic leftLongCast rightLongCast leftTopCast rightTopCast

theorem source_gcd_monic (p : Nat) [Fact (Nat.Prime p)] (norm parent : List Int)
    (parentNonzero : fromCoefficients (castCoefficients p parent) ≠ 0) :
    (fromCoefficients (castCoefficients p (sourceMonicGcd p norm parent))).Monic := by
  rcases sourceMonicGcd_spec p norm parent with zero | monic
  · exact False.elim (sourceMonicGcd_nonzero_of_parent_nonzero p norm parent parentNonzero zero.1)
  · exact monic.1

/-- This is the exact quotient selected inside the source-gcd constructor,
not an assumed factorization of the parent polynomial. -/
theorem source_gcd_factor_preserved (p : Nat) [Fact (Nat.Prime p)]
    (original f : Polynomial (ZMod p)) (norm parent : List Int)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentValid : Valid original f ⟨fromCoefficients (castCoefficients p parent), yRoot⟩)
    (parentCanonical : normalizeFieldArray p parent = parent)
    (factorLong : 1 < (sourceMonicGcd p norm parent).length)
    (proper : (sourceMonicGcd p norm parent).length < parent.length) :
    Preserved original f (RuntimeSplit.ofSourceGcdProperFactor p f norm parent yRoot
      parentCanonical factorLong proper) := by
  let factor := sourceMonicGcd p norm parent
  have nonempty : factor ≠ [] := by
    intro empty
    simp only [factor, empty, List.length_nil] at factorLong
    omega
  let certificate := sourceMonicGcd_proper_factor_certificate p norm parent
    parentCanonical factorLong proper
  let inverse := Classical.choose certificate
  have found := Classical.choose_spec certificate
  let inverseLaw := Classical.choose found.2
  have checked := Classical.choose_spec found.2
  let quotient := (sourceDivisionResult p factor.dropLast parent
    (factor.getLast nonempty) inverse inverseLaw).1
  have reconstruction : multiplyIntegerLoops p factor quotient = parent := checked.2.2.1
  have quotientLong : 1 < quotient.length := checked.2.2.2.1
  have quotientTop : ((quotient.getLast checked.2.2.2.2.choose : Int) : ZMod p) ≠ 0 :=
    checked.2.2.2.2.choose_spec
  have factorTop : ((factor.getLast nonempty : Int) : ZMod p) ≠ 0 := by
    have canonical : normalizeFieldArray p factor = factor := sourceMonicGcd_canonical p norm parent
    have nonzero := normalizeFieldArray_lead_nonzero p factor (by rw [canonical]; exact nonempty)
    simpa only [canonical] using nonzero
  exact integer_factor_arrays_preserved p original f parent factor quotient yRoot parentValid
    reconstruction (source_gcd_monic p norm parent parentValid.monic.ne_zero)
    factorLong quotientLong factorTop quotientTop

theorem source_gcd_decision_preserved (p : Nat) [Fact (Nat.Prime p)]
    (original f : Polynomial (ZMod p)) (norm parent : List Int)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentValid : Valid original f ⟨fromCoefficients (castCoefficients p parent), yRoot⟩)
    (parentCanonical : normalizeFieldArray p parent = parent)
    (nonunit : sourceMonicGcd p norm parent ≠ [1])
    (proper : sourceMonicGcd p norm parent ≠ parent) :
    Preserved original f (RuntimeSplit.ofSourceGcdProperDecision p f norm parent yRoot
      parentCanonical parentValid.monic nonunit proper) :=
  source_gcd_factor_preserved p original f norm parent yRoot parentValid parentCanonical
    (sourceMonicGcd_nonunit_long p norm parent parentValid.monic.ne_zero nonunit)
    (sourceMonicGcd_proper_length p norm parent parentCanonical parentValid.monic proper)

theorem python_signed_root_preserved (p : Nat) [Fact (Nat.Prime p)]
    (original : Polynomial (ZMod p)) (initial u v f inverse : List Int)
    (parentValid : Valid original (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩)
    (normZero : pythonReducedNorm p initial 1 1 u v f = [])
    (inverseOne : (sourceDivisionResult p initial
      (multiplyIntegerLoops p v inverse) 1 1 (by simp)).2 = [1]) :
    Preserved original (fromCoefficients (castCoefficients p f))
      (RuntimeSplit.ofPythonIntegerSignedRoot p initial u v f inverse normZero inverseOne) := by
  have normMeaning := pythonReducedNorm_correct p initial u v f 1 1 (by simp)
  have normPolynomialZero :
      ((fromCoefficients (castCoefficients p u)) ^ 2 -
        (fromCoefficients (castCoefficients p v)) ^ 2 * fromCoefficients (castCoefficients p f)) %ₘ
        fromCoefficients (castCoefficients p (initial ++ [1])) = 0 := by
    simpa only [normZero, castCoefficients, fromCoefficients_empty, integerNorm_correct,
      normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one]
      using normMeaning.symm
  exact signed_root_invariant original _ _ _ _ _ _ parentValid normPolynomialZero
    (sourceDivisionResult_inverse_certificate p initial v inverse 1 1 (by simp) inverseOne)

theorem csharp_signed_root_preserved (p : Nat) [Fact (Nat.Prime p)]
    (original : Polynomial (ZMod p)) (initial u v f inverse : List Int)
    (parentValid : Valid original (fromCoefficients (castCoefficients p f))
      ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩)
    (normZero : csharpReducedNorm p initial 1 1 u v f = [])
    (inverseOne : (sourceDivisionResult p initial
      (multiplyIntegerLoops p v inverse) 1 1 (by simp)).2 = [1]) :
    Preserved original (fromCoefficients (castCoefficients p f))
      (RuntimeSplit.ofCsharpIntegerSignedRoot p initial u v f inverse normZero inverseOne) := by
  have normMeaning := csharpReducedNorm_correct p initial u v f 1 1 (by simp)
  have normPolynomialZero :
      ((fromCoefficients (castCoefficients p u)) ^ 2 -
        (fromCoefficients (castCoefficients p v)) ^ 2 * fromCoefficients (castCoefficients p f)) %ₘ
        fromCoefficients (castCoefficients p (initial ++ [1])) = 0 := by
    simpa only [normZero, castCoefficients, fromCoefficients_empty, integerNorm_correct,
      normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one]
      using normMeaning.symm
  exact signed_root_invariant original _ _ _ _ _ _ parentValid normPolynomialZero
    (sourceDivisionResult_inverse_certificate p initial v inverse 1 1 (by simp) inverseOne)

end Cryptopals.SchoofIntegerSplitInvariant
