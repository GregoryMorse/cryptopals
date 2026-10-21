import SchoofIntBridge

set_option autoImplicit false

/-! A schoolbook Bézout reconstruction is an independently checkable
certificate that a polynomial is a unit modulo the candidate kernel.
The hosts may use extended Euclid to find the witnesses, but the accepted
result needs only this product identity. -/
namespace Cryptopals.SEAElkiesUnitProductCertificate

open Polynomial SchoofTorsionRing SchoofIntBridge

theorem unit_product_certifies_gcd_one (p : Nat)
    [Fact (Nat.Prime p)]
    (value modulus inverse quotient : List Int)
    (reconstructed :
      normalizeFieldArray p
        (multiplyIntegerLoops p value inverse) =
      normalizeFieldArray p
        (sourceIntegerAdd p
          (multiplyIntegerLoops p modulus quotient) [1])) :
    sourceMonicGcd p value modulus = [1] := by
  have equality := congrArg
    (fun coefficients => fromCoefficients (castCoefficients p coefficients))
    reconstructed
  rw [normalizeFieldArray_polynomial,
    normalizeFieldArray_polynomial,
    multiplyIntegerLoops_correct,
    sourceIntegerAdd_correct,
    multiplyIntegerLoops_correct] at equality
  have oneArray :
      fromCoefficients (castCoefficients p [1]) =
        (1 : Polynomial (ZMod p)) := by
    simp [castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty]
  rw [oneArray] at equality
  have coprime : IsCoprime
      (fromCoefficients (castCoefficients p modulus))
      (fromCoefficients (castCoefficients p value)) := by
    refine ⟨-fromCoefficients (castCoefficients p quotient),
      fromCoefficients (castCoefficients p inverse), ?_⟩
    linear_combination equality
  exact sourceMonicGcd_eq_one_of_gcd_isUnit p value modulus
    (EuclideanDomain.gcd_isUnit_iff.mpr coprime)

end Cryptopals.SEAElkiesUnitProductCertificate
