import SEAElkiesProductAcceptedTrace
import SEAElkiesUnitProductCertificate

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! Source-shaped finite receipts for both initial polynomial units and
the full odd division factor suffice for an accepted checked SEA residue.
The host may search for these witnesses by gcd, extended Euclid, and
division; the trace theorem uses only the independently reconstructed
schoolbook identities and the accepted checked retry. -/
namespace Cryptopals.SEAElkiesCertifiedAcceptedTrace

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofIntegerCertificate SchoofDivisionSource
open SEAElkiesSourceContext SEAElkiesUnitProductCertificate
open SEAElkiesProductAcceptedTrace

set_option linter.style.haveILetI false in
theorem certified_product_acceptance_returns_trace
    (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (largeField : 3 < p)
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [CharP K p]
    [(QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0) (python : Bool)
    (initial cubicArray coefficients quotient : List Int)
    (positive : 0 < initial.length)
    [Fact (Nat.Prime (2 * initial.length + 1))]
    (curveEncoding : fromCoefficients (castCoefficients p cubicArray) =
      cubic (a : ZMod p) (b : ZMod p))
    (derivativeInverse derivativeQuotient
      cubicInverse cubicQuotient : List Int)
    (derivativeReceipt :
      normalizeFieldArray p
        (multiplyIntegerLoops p
          (normalizeFieldArray p
            (integerDerivative p (initial ++ [1])))
          derivativeInverse) =
      normalizeFieldArray p
        (sourceIntegerAdd p
          (multiplyIntegerLoops p (initial ++ [1])
            derivativeQuotient) [1]))
    (cubicReceipt :
      normalizeFieldArray p
        (multiplyIntegerLoops p cubicArray cubicInverse) =
      normalizeFieldArray p
        (sourceIntegerAdd p
          (multiplyIntegerLoops p (initial ++ [1])
            cubicQuotient) [1]))
    (divisionReturned : divisionPolynomial p a b
      (2 * initial.length + 1) = some coefficients)
    (factorReceipt :
      normalizeFieldArray p
        (multiplyIntegerLoops p quotient (initial ++ [1])) =
      normalizeFieldArray p coefficients)
    (residue : Nat)
    (accepted :
      let derivativePassed := unit_product_certifies_gcd_one p
        (normalizeFieldArray p
          (integerDerivative p (initial ++ [1])))
        (initial ++ [1]) derivativeInverse derivativeQuotient
        derivativeReceipt
      let cubicPassed := unit_product_certifies_gcd_one p
        cubicArray (initial ++ [1]) cubicInverse cubicQuotient
        cubicReceipt
      ∃ nonempty : castCoefficients p (initial ++ [1]) ≠ [],
        let ctx := sourceContext p (algebraMap (ZMod p) K) twoNonzero
          (a : ZMod p) (b : ZMod p) python initial cubicArray positive
          curveEncoding derivativePassed cubicPassed
        SEAElkiesHostRetryReturn.sourceRetryTrace ctx.curve
          (SEAElkiesSourceControlFlow.attempt ctx.curve initial.length
            (SEAElkiesPureGuards.orderCall ctx.curve)
            (SEAElkiesPureGuards.prepare ctx.curve)
            (fun child index => SEAElkiesPureGuards.kernelCall p ctx.curve
              child ctx.a (castCoefficients p (initial ++ [1]))
              nonempty index.val)
            (fun child candidate => SEAElkiesTotalCallbacks.compare p ctx
              child candidate)
            (fun child index => SEAElkiesTotalCallbacks.advance p ctx
              child index.val))
          ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩ =
            some residue)
    (odd : p % 2 = 1)
    (distinct : (p : ZMod (2 * initial.length + 1)) ≠ 0) :
    (SchoofGeneralFrobenius.actualTrace p a b :
      ZMod (2 * initial.length + 1)) =
      (residue : ZMod (2 * initial.length + 1)) +
        (p : ZMod (2 * initial.length + 1)) /
          (residue : ZMod (2 * initial.length + 1)) := by
  have derivativePassed := unit_product_certifies_gcd_one p
    (normalizeFieldArray p
      (integerDerivative p (initial ++ [1])))
    (initial ++ [1]) derivativeInverse derivativeQuotient
    derivativeReceipt
  have cubicPassed := unit_product_certifies_gcd_one p
    cubicArray (initial ++ [1]) cubicInverse cubicQuotient
    cubicReceipt
  exact product_checked_acceptance_returns_trace p a b largeField
    twoNonzero python initial cubicArray coefficients quotient positive
    curveEncoding derivativePassed cubicPassed divisionReturned
    factorReceipt residue accepted odd distinct

end Cryptopals.SEAElkiesCertifiedAcceptedTrace
