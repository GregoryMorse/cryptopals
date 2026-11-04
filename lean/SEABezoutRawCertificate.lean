import SEABezoutRawDivisionWork
import SchoofPolynomialInverseWork

set_option autoImplicit false
set_option Elab.async false

/-! The old remainder-one proof used canonical modulus coefficients to
establish positive polynomial degree. A raw monic kernel has the same
polynomial and degree after normalization, so that premise is derived
from leading one and positive original degree instead. -/
namespace Cryptopals.SEABezoutRawCertificate

open Polynomial SchoofIntBridge SchoofTorsionRing SEAKernelGcdRawFinish

theorem one_mod_parent (p : Nat) [Fact (Nat.Prime p)] (low : List Int) (positive : 0<low.length) :
    (1 : (ZMod p)[X]) % fromCoefficients (castCoefficients p (kernel low))=1 := by
  rw [← normalizeFieldArray_polynomial p (kernel low),normalize_kernel p (Fact.out : Nat.Prime p).one_lt]
  exact SchoofPolynomialInverseCertificate.one_mod_parent p (reduceIntegerCoefficients p low) 1
    (by simpa only [reduceIntegerCoefficients,List.length_map] using positive)
    (canonical_normalized p (Fact.out : Nat.Prime p).one_lt low)

theorem remainder_one (p : Nat) [Fact (Nat.Prime p)] (low value result : List Int) (positive : 0<low.length)
    (certificate : ∃ quotient : (ZMod p)[X],
      fromCoefficients (castCoefficients p value)*fromCoefficients (castCoefficients p result)=
        fromCoefficients (castCoefficients p (kernel low))*quotient+1) :
    (sourceDivisionResult p low (multiplyIntegerLoops p value result) 1 1 (by simp)).2=[1] := by
  obtain ⟨quotient,equation⟩ := certificate
  have difference : fromCoefficients (castCoefficients p (kernel low)) ∣
      fromCoefficients (castCoefficients p (multiplyIntegerLoops p value result))-1 := by
    refine ⟨quotient,?_⟩
    rw [multiplyIntegerLoops_correct,equation]
    ring
  have one : fromCoefficients (castCoefficients p
      (sourceDivisionResult p low (multiplyIntegerLoops p value result) 1 1 (by simp)).2)=1 := by
    rw [sourceDivisionResult_polynomial_mod]
    change fromCoefficients (castCoefficients p (multiplyIntegerLoops p value result)) %
      fromCoefficients (castCoefficients p (kernel low))=1
    rw [Polynomial.mod_eq_of_dvd_sub difference,one_mod_parent p low positive]
  have array := (normalizeFieldArray_eq_one_iff_polynomial_one p _).mpr one
  rw [sourceDivisionResult_remainder_canonical] at array
  exact array

theorem finish_checks (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low value finalC : List Int)
    (gcdLead gcdInverse : Int) (gcdLaw : (gcdLead : ZMod p)*(gcdInverse : ZMod p)=1)
    (positive : 0<low.length)
    (invariant : fromCoefficients (castCoefficients p (kernel low)) ∣
      fromCoefficients (castCoefficients p [gcdLead])-
        fromCoefficients (castCoefficients p finalC)*fromCoefficients (castCoefficients p value)) :
    let report := SchoofPolynomialInverseWork.finish skip p low value finalC 1 1 gcdLead gcdInverse (by simp)
    report.remainder=[1] ∧ report.reconstructed=report.product := by
  let candidate := (sourceDivisionResult p low (multiplyIntegerLoops p finalC [gcdInverse]) 1 1 (by simp)).2
  let product := multiplyIntegerLoops p value candidate
  have certificate := SchoofPolynomialInverseCertificate.scaled_inverse_certificate p low value finalC
    1 1 gcdLead gcdInverse (by simp) gcdLaw invariant
  have first := remainder_one p low value candidate positive certificate
  have second := SchoofPolynomialInverseCertificate.reconstruction_literal p low product 1 1 (by simp)
    (SchoofPolynomialArrayBounds.product_canonical p value candidate)
  exact ⟨first,second⟩

end Cryptopals.SEABezoutRawCertificate
