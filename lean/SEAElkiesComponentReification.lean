import SEAElkiesArrayReification
import SchoofComponentInvariant

set_option autoImplicit false

/-! Canonical host arrays for any valid recursive SEA component. The
component modulus is monic and positive-degree, so its last source cell
is literally `1`, as required by both hosts' polynomial divider. -/
namespace Cryptopals.SEAElkiesComponentReification

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesArrayReification

structure SourceArrays (p : Nat) [Fact (Nat.Prime p)]
    (curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p)) where
  initial : List Int
  curveArray : List Int
  modulusCorrect :
    fromCoefficients (castCoefficients p (initial ++ [1])) =
      component.modulus
  modulusCanonical : normalizeFieldArray p (initial ++ [1]) =
    initial ++ [1]
  curveCorrect : fromCoefficients (castCoefficients p curveArray) = curve
  curveCanonical : normalizeFieldArray p curveArray = curveArray
  degree : initial.length = component.modulus.natDegree
  positive : 0 < initial.length

noncomputable def reifyValidComponent (p : Nat) [Fact (Nat.Prime p)]
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component) :
    SourceArrays p curve component where
  initial := monicInitial p component.modulus
  curveArray := canonicalCoefficients p curve
  modulusCorrect := monicInitial_correct p component.modulus valid.monic
  modulusCanonical := monicInitial_canonical p component.modulus valid.monic
  curveCorrect := canonicalCoefficients_correct p curve
  curveCanonical := canonicalCoefficients_canonical p curve
  degree := monicInitial_length p component.modulus
  positive := by
    rw [monicInitial_length]
    exact valid.positive

theorem SourceArrays.operandBounds (p : Nat) [Fact (Nat.Prime p)]
    (curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (arrays : SourceArrays p curve component)
    (value : Pair (Polynomial (ZMod p)))
    (constantReduced : value.constant.natDegree < component.modulus.natDegree)
    (timesYReduced : value.timesY.natDegree < component.modulus.natDegree) :
    (canonicalPair p value).constant.length ≤ arrays.initial.length ∧
      (canonicalPair p value).timesY.length ≤ arrays.initial.length := by
  apply canonicalPair_length_le p arrays.initial.length value
  · rw [arrays.degree]
    omega
  · rw [arrays.degree]
    omega

theorem SourceArrays.reducedOperandBounds (p : Nat) [Fact (Nat.Prime p)]
    (curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (arrays : SourceArrays p curve component)
    (monic : component.modulus.Monic)
    (value : Pair (Polynomial (ZMod p))) :
    (canonicalPair p (reducePair component.modulus value)).constant.length ≤
      arrays.initial.length ∧
    (canonicalPair p (reducePair component.modulus value)).timesY.length ≤
      arrays.initial.length := by
  have notOne : component.modulus ≠ 1 := by
    intro equal
    have positive := arrays.positive
    rw [arrays.degree, equal] at positive
    simp at positive
  apply arrays.operandBounds p curve component
  · exact Polynomial.natDegree_modByMonic_lt value.constant monic notOne
  · exact Polynomial.natDegree_modByMonic_lt value.timesY monic notOne

theorem reducePair_idempotent (p : Nat) [Fact (Nat.Prime p)]
    (modulus : Polynomial (ZMod p)) (monic : modulus.Monic)
    (value : Pair (Polynomial (ZMod p))) :
    reducePair modulus (reducePair modulus value) =
      reducePair modulus value := by
  apply Pair.ext
  · exact (Polynomial.modByMonic_eq_self_iff monic).2
      (Polynomial.degree_modByMonic_lt value.constant monic)
  · exact (Polynomial.modByMonic_eq_self_iff monic).2
      (Polynomial.degree_modByMonic_lt value.timesY monic)

end Cryptopals.SEAElkiesComponentReification
