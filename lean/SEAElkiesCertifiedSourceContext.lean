import SEAElkiesSourceContext
import SEAElkiesUnitProductCertificate

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! The two independently reconstructed Bézout identities replace the
initial source-gcd success premises when constructing a checked SEA context.
They are finite array receipts, suitable for both Python and C# guards. -/
namespace Cryptopals.SEAElkiesCertifiedSourceContext

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofIntegerCertificate
open SchoofComponentInvariant SchoofSplitTermination
open SEAElkiesInstantiatedCallbacks SEAElkiesReachedTrajectory
open SEAElkiesSourceContext SEAElkiesUnitProductCertificate

theorem unit_receipts_supply_context (p : Nat)
    [Fact (Nat.Prime p)]
    {K : Type} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K) (twoNonzero : (2 : K) ≠ 0)
    (a b : ZMod p) (python : Bool)
    (initial cubicArray : List Int) (positive : 0 < initial.length)
    (curveEncoding : fromCoefficients
      (castCoefficients p cubicArray) = cubic a b)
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
            cubicQuotient) [1])) :
    let kernel := fromCoefficients
      (castCoefficients p (initial ++ [1]))
    ∃ ctx : Context p K,
      ctx.hom = hom ∧ ctx.original = kernel ∧
      ctx.curve = cubic a b ∧ ctx.a = a ∧ ctx.python = python ∧
      Valid ctx.original ctx.curve
        (⟨kernel, none⟩ : RuntimeComponent (ZMod p)) ∧
      RootNormalized
        (⟨kernel, none⟩ : RuntimeComponent (ZMod p)) := by
  have derivativePassed := unit_product_certifies_gcd_one p
    (normalizeFieldArray p
      (integerDerivative p (initial ++ [1])))
    (initial ++ [1]) derivativeInverse derivativeQuotient
    derivativeReceipt
  have cubicPassed := unit_product_certifies_gcd_one p
    cubicArray (initial ++ [1]) cubicInverse cubicQuotient
    cubicReceipt
  exact source_checks_supply_context p hom twoNonzero a b python
    initial cubicArray positive curveEncoding derivativePassed cubicPassed

end Cryptopals.SEAElkiesCertifiedSourceContext
