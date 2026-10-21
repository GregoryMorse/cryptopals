import SEAElkiesSourceContext
import SEAElkiesProductFactorCertificate

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! A reconstructed quotient certifies an accepted SEA trace without
trusting the divider's empty-remainder report. The Python and C# guards
still check that report, but soundness can use the independent schoolbook
product equality alone. -/
namespace Cryptopals.SEAElkiesProductAcceptedTrace

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofIntegerCertificate
open SchoofDivisionSource SEAElkiesSourceContext
open SEAElkiesProductFactorCertificate

set_option linter.style.haveILetI false in
theorem product_checked_acceptance_returns_trace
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
    (derivativePassed : sourceMonicGcd p
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))
      (initial ++ [1]) = [1])
    (cubicPassed : sourceMonicGcd p cubicArray
      (initial ++ [1]) = [1])
    (divisionReturned : divisionPolynomial p a b
      (2 * initial.length + 1) = some coefficients)
    (reconstructed :
      normalizeFieldArray p
        (multiplyIntegerLoops p quotient (initial ++ [1])) =
      normalizeFieldArray p coefficients)
    (residue : Nat)
    (accepted :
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
  have factor := exact_product_certifies_factor p
    (initial ++ [1]) quotient coefficients reconstructed
  have remainderZero :
      (sourceDivisionResult p initial coefficients 1 1 (by simp)).2 = [] :=
    sourceDivisionResult_remainder_nil_of_dvd p initial coefficients
      1 1 (by simp) factor
  exact source_array_checked_acceptance_returns_trace p a b largeField
    twoNonzero python initial cubicArray coefficients positive
    curveEncoding derivativePassed cubicPassed divisionReturned
    remainderZero residue accepted odd distinct

end Cryptopals.SEAElkiesProductAcceptedTrace
