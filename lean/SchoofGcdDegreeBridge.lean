import SchoofTwoTorsion

set_option autoImplicit false

/-! Total array-gcd degree interpretation. Neither input is required to
be nonzero. In particular the native cubic-first call is covered when
the Frobenius difference is the zero polynomial. -/
namespace Cryptopals.SchoofGcdDegreeBridge

open Polynomial SchoofIntBridge SchoofTorsionRing

theorem source_length_degree (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    1 < (sourceMonicGcd p left right).length ↔
      0 < (EuclideanDomain.gcd (fromCoefficients (castCoefficients p right))
        (fromCoefficients (castCoefficients p left))).natDegree := by
  let outputArray := sourceMonicGcd p left right
  let output := fromCoefficients (castCoefficients p outputArray)
  let g := EuclideanDomain.gcd (fromCoefficients (castCoefficients p right))
    (fromCoefficients (castCoefficients p left))
  have canonical := sourceMonicGcd_canonical p left right
  change normalizeFieldArray p outputArray = outputArray at canonical
  rcases sourceMonicGcd_spec p left right with zero | ⟨monic, scalar, scalarNonzero, outputEq⟩
  · have empty : outputArray = [] := by
      have normalized := (normalizeFieldArray_eq_nil_iff_polynomial_zero p outputArray).mpr zero.1
      exact canonical.symm.trans normalized
    change 1 < outputArray.length ↔ 0 < g.natDegree
    have gZero : g = 0 := zero.2
    simp only [empty, List.length_nil, gZero, Polynomial.natDegree_zero]
    omega
  · have outputNonzero : output ≠ 0 := monic.ne_zero
    change output = g * C scalar at outputEq
    have gNonzero : g ≠ 0 := by
      intro zero
      apply outputNonzero
      rw [outputEq, zero, zero_mul]
    have arrayNonempty : outputArray ≠ [] := by
      intro empty
      apply outputNonzero
      simp only [output, empty, castCoefficients, fromCoefficients_empty]
    have outputDegree := normalizeFieldArray_natDegree p outputArray (by
      simpa only [canonical] using arrayNonempty)
    rw [canonical] at outputDegree
    have equalDegree : output.natDegree = g.natDegree := by
      rw [outputEq, Polynomial.natDegree_mul gNonzero (Polynomial.C_ne_zero.mpr scalarNonzero)]
      simp
    change output.natDegree = outputArray.length - 1 at outputDegree
    change 1 < outputArray.length ↔ 0 < g.natDegree
    rw [← equalDegree, outputDegree]
    have positive := List.length_pos_of_ne_nil arrayNonempty
    omega

theorem euclidean_gcd_degree_comm {K : Type*} [Field K] [DecidableEq K]
    (left right : Polynomial K) :
    (EuclideanDomain.gcd left right).natDegree = (EuclideanDomain.gcd right left).natDegree := by
  have first := EuclideanDomain.dvd_gcd (EuclideanDomain.gcd_dvd_right left right)
    (EuclideanDomain.gcd_dvd_left left right)
  have second := EuclideanDomain.dvd_gcd (EuclideanDomain.gcd_dvd_right right left)
    (EuclideanDomain.gcd_dvd_left right left)
  exact Polynomial.natDegree_eq_of_degree_eq
    (Polynomial.degree_eq_degree_of_associated (associated_of_dvd_dvd first second))

theorem source_long_comm (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    1 < (sourceMonicGcd p left right).length ↔ 1 < (sourceMonicGcd p right left).length := by
  rw [source_length_degree, source_length_degree, euclidean_gcd_degree_comm]

theorem trace_mod_two_native_order (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : ZMod p) [(QuadraticTwistCount.shortCurve a b).IsElliptic]
    (cubicArray fixedArray : List Int) (remainder : Polynomial (ZMod p))
    (cubicRepresentation : fromCoefficients (castCoefficients p cubicArray) = cubic a b)
    (fixedRepresentation : fromCoefficients (castCoefficients p fixedArray) = remainder - X)
    (sameRemainder : remainder % cubic a b = (X ^ p : Polynomial (ZMod p)) % cubic a b) :
    ((p : Int) + 1 - (Nat.card (QuadraticTwistCount.shortCurve a b).Point : Int)) % 2 = 0 ↔
      1 < (sourceMonicGcd p cubicArray fixedArray).length :=
  (SchoofTwoTorsion.trace_mod_two_iff_source_gcd_long p large a b cubicArray fixedArray remainder
    cubicRepresentation fixedRepresentation sameRemainder).trans (source_long_comm p fixedArray cubicArray)

end Cryptopals.SchoofGcdDegreeBridge
