import SEAElkiesCheckedAcceptedTrace
import SchoofDerivativeCheck

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! The two initial source-shaped gcd guards construct the squarefree
factor and cubic Bézout certificates needed by the checked SEA callbacks.
The initial monic component is valid and root-normalized automatically. -/
namespace Cryptopals.SEAElkiesSourceContext

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofIntegerCertificate
open SchoofComponentInvariant SchoofSplitTermination
open SEAElkiesInstantiatedCallbacks SEAElkiesReachedTrajectory

theorem squarefree_of_source_derivative_gcd (p : Nat)
    [Fact (Nat.Prime p)] (initial : List Int)
    (passed : sourceMonicGcd p
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))
      (initial ++ [1]) = [1]) :
    Squarefree
      (fromCoefficients (castCoefficients p (initial ++ [1]))) := by
  let parent := fromCoefficients (castCoefficients p (initial ++ [1]))
  let derivative := normalizeFieldArray p
    (integerDerivative p (initial ++ [1]))
  have derivativeMeaning :
      fromCoefficients (castCoefficients p derivative) =
        parent.derivative := by
    rw [normalizeFieldArray_polynomial, integerDerivative_correct]
  obtain ⟨inverse, quotient, certificate⟩ :=
    sourceMonicGcd_one_has_bezout p derivative (initial ++ [1])
      passed
  have coprime : IsCoprime parent parent.derivative := by
    rw [← derivativeMeaning]
    refine ⟨-quotient, inverse, ?_⟩
    linear_combination certificate
  have separable : parent.Separable :=
    (Polynomial.separable_def parent).mpr coprime
  exact PerfectField.separable_iff_squarefree.mp separable

theorem cubic_bezout_of_source_gcd (p : Nat)
    [Fact (Nat.Prime p)] (a b : ZMod p)
    (initial cubicArray : List Int)
    (curveEncoding : fromCoefficients
      (castCoefficients p cubicArray) = cubic a b)
    (passed : sourceMonicGcd p cubicArray (initial ++ [1]) = [1]) :
    ∃ inverse quotient : Polynomial (ZMod p),
      cubic a b * inverse =
        fromCoefficients (castCoefficients p (initial ++ [1])) *
          quotient + 1 := by
  obtain ⟨inverse, quotient, certificate⟩ :=
    sourceMonicGcd_one_has_bezout p cubicArray (initial ++ [1])
      passed
  exact ⟨inverse, quotient, by simpa only [curveEncoding] using certificate⟩

theorem source_checks_supply_context (p : Nat)
    [Fact (Nat.Prime p)]
    {K : Type} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K) (twoNonzero : (2 : K) ≠ 0)
    (a b : ZMod p) (python : Bool)
    (initial cubicArray : List Int) (positive : 0 < initial.length)
    (curveEncoding : fromCoefficients
      (castCoefficients p cubicArray) = cubic a b)
    (derivativePassed : sourceMonicGcd p
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))
      (initial ++ [1]) = [1])
    (cubicPassed : sourceMonicGcd p cubicArray
      (initial ++ [1]) = [1]) :
    let kernel := fromCoefficients
      (castCoefficients p (initial ++ [1]))
    ∃ ctx : Context p K,
      ctx.hom = hom ∧ ctx.original = kernel ∧
      ctx.curve = cubic a b ∧ ctx.a = a ∧ ctx.python = python ∧
      Valid ctx.original ctx.curve
        (⟨kernel, none⟩ : RuntimeComponent (ZMod p)) ∧
      RootNormalized
        (⟨kernel, none⟩ : RuntimeComponent (ZMod p)) := by
  dsimp only
  let kernel := fromCoefficients
    (castCoefficients p (initial ++ [1]))
  have squarefree := squarefree_of_source_derivative_gcd p initial
    derivativePassed
  obtain ⟨inverse, quotient, bezout⟩ :=
    cubic_bezout_of_source_gcd p a b initial cubicArray
      curveEncoding cubicPassed
  let ctx : Context p K := {
    hom := hom
    original := kernel
    curve := cubic a b
    originalSquarefree := squarefree
    inverseF := inverse
    originalQuotient := quotient
    cubicCertificate := bezout
    twoNonzero := twoNonzero
    a := a
    python := python
  }
  have shape := SEAElkiesSourceFactorAcceptance.source_monic_kernel_degree
    p initial
  have valid : Valid ctx.original ctx.curve
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)) :=
    initial_valid kernel (cubic a b) shape.1 (by
      rw [shape.2]
      exact positive)
  have normalized : RootNormalized
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)) := by
    intro root selected
    cases selected
  exact ⟨ctx, rfl, rfl, rfl, rfl, rfl, valid, normalized⟩

noncomputable def sourceContext (p : Nat) [Fact (Nat.Prime p)]
    {K : Type} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K) (twoNonzero : (2 : K) ≠ 0)
    (a b : ZMod p) (python : Bool)
    (initial cubicArray : List Int) (positive : 0 < initial.length)
    (curveEncoding : fromCoefficients
      (castCoefficients p cubicArray) = cubic a b)
    (derivativePassed : sourceMonicGcd p
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))
      (initial ++ [1]) = [1])
    (cubicPassed : sourceMonicGcd p cubicArray
      (initial ++ [1]) = [1]) : Context p K :=
  Classical.choose (source_checks_supply_context p hom twoNonzero
    a b python initial cubicArray positive curveEncoding
    derivativePassed cubicPassed)

theorem sourceContext_spec (p : Nat) [Fact (Nat.Prime p)]
    {K : Type} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K) (twoNonzero : (2 : K) ≠ 0)
    (a b : ZMod p) (python : Bool)
    (initial cubicArray : List Int) (positive : 0 < initial.length)
    (curveEncoding : fromCoefficients
      (castCoefficients p cubicArray) = cubic a b)
    (derivativePassed : sourceMonicGcd p
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))
      (initial ++ [1]) = [1])
    (cubicPassed : sourceMonicGcd p cubicArray
      (initial ++ [1]) = [1]) :
    let ctx := sourceContext p hom twoNonzero a b python initial
      cubicArray positive curveEncoding derivativePassed cubicPassed
    let kernel := fromCoefficients
      (castCoefficients p (initial ++ [1]))
    ctx.hom = hom ∧ ctx.original = kernel ∧
      ctx.curve = cubic a b ∧ ctx.a = a ∧ ctx.python = python ∧
      Valid ctx.original ctx.curve
        (⟨kernel, none⟩ : RuntimeComponent (ZMod p)) ∧
      RootNormalized
        (⟨kernel, none⟩ : RuntimeComponent (ZMod p)) := by
  exact Classical.choose_spec
    (source_checks_supply_context p hom twoNonzero a b python
      initial cubicArray positive curveEncoding derivativePassed cubicPassed)

theorem source_kernel_array_shape (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) :
    let low := castCoefficients p (initial ++ [1])
    ∃ nonempty : low ≠ [],
      low.getLast nonempty = 1 ∧
        fromCoefficients (low.dropLast.reverse.reverse ++ [1]) =
          fromCoefficients (castCoefficients p (initial ++ [1])) := by
  dsimp only
  have lowEq : castCoefficients p (initial ++ [1]) =
      castCoefficients p initial ++ [1] := by
    simp [castCoefficients_append, castCoefficients]
  have nonempty : castCoefficients p (initial ++ [1]) ≠ [] := by
    rw [lowEq]
    simp
  refine ⟨nonempty, ?_, ?_⟩
  · simp [lowEq]
  · simp [lowEq]

set_option linter.style.haveILetI false in
/-- Source-shaped derivative, cubic, and odd-division checks suffice for
the accepted checked SEA trace formula. The only execution premise is an
accepted run of the explicitly constructed checked callback context;
the kernel-array orientation remains an explicit finite receipt. -/
theorem source_checked_acceptance_returns_trace
    (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (largeField : 3 < p)
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [CharP K p]
    [(QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0) (python : Bool)
    (initial cubicArray coefficients : List Int)
    (positive : 0 < initial.length)
    [Fact (Nat.Prime (2 * initial.length + 1))]
    (curveEncoding : fromCoefficients (castCoefficients p cubicArray) =
      cubic (a : ZMod p) (b : ZMod p))
    (derivativePassed : sourceMonicGcd p
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))
      (initial ++ [1]) = [1])
    (cubicPassed : sourceMonicGcd p cubicArray
      (initial ++ [1]) = [1])
    (divisionReturned : SchoofDivisionSource.divisionPolynomial p a b
      (2 * initial.length + 1) = some coefficients)
    (remainderZero :
      (sourceDivisionResult p initial coefficients 1 1 (by simp)).2 = [])
    (kernelLow : List (ZMod p)) (nonempty : kernelLow ≠ [])
    (leadingOne : kernelLow.getLast nonempty = 1)
    (encoding : fromCoefficients
      (kernelLow.dropLast.reverse.reverse ++ [1]) =
        fromCoefficients (castCoefficients p (initial ++ [1])))
    (residue : Nat)
    (accepted :
      let ctx := sourceContext p (algebraMap (ZMod p) K) twoNonzero
        (a : ZMod p) (b : ZMod p) python initial cubicArray positive
        curveEncoding derivativePassed cubicPassed
      SEAElkiesHostRetryReturn.sourceRetryTrace ctx.curve
        (SEAElkiesSourceControlFlow.attempt ctx.curve initial.length
          (SEAElkiesPureGuards.orderCall ctx.curve)
          (SEAElkiesPureGuards.prepare ctx.curve)
          (fun child index => SEAElkiesPureGuards.kernelCall p ctx.curve
            child ctx.a kernelLow nonempty index.val)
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
  let ctx := sourceContext p (algebraMap (ZMod p) K) twoNonzero
    (a : ZMod p) (b : ZMod p) python initial cubicArray positive
    curveEncoding derivativePassed cubicPassed
  obtain ⟨homEq, _, curveEq, aEq, _, valid, normalized⟩ :=
    sourceContext_spec p (algebraMap (ZMod p) K) twoNonzero
      (a : ZMod p) (b : ZMod p) python initial cubicArray positive
      curveEncoding derivativePassed cubicPassed
  have shape :=
    SEAElkiesSourceFactorAcceptance.source_monic_kernel_degree
      p initial
  exact SEAElkiesCheckedAcceptedTrace.accepted_checked_source_division_returns_trace
    p a b largeField ctx homEq aEq curveEq initial.length positive
    (fromCoefficients (castCoefficients p (initial ++ [1])))
    shape.1 shape.2 kernelLow nonempty leadingOne encoding
    initial coefficients rfl divisionReturned remainderZero
    valid normalized residue accepted odd distinct

set_option linter.style.haveILetI false in
/-- In the source array orientation, the monic kernel shape is automatic.
The only run premise is that the checked retry actually returns a residue. -/
theorem source_array_checked_acceptance_returns_trace
    (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (largeField : 3 < p)
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [CharP K p]
    [(QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0) (python : Bool)
    (initial cubicArray coefficients : List Int)
    (positive : 0 < initial.length)
    [Fact (Nat.Prime (2 * initial.length + 1))]
    (curveEncoding : fromCoefficients (castCoefficients p cubicArray) =
      cubic (a : ZMod p) (b : ZMod p))
    (derivativePassed : sourceMonicGcd p
      (normalizeFieldArray p (integerDerivative p (initial ++ [1])))
      (initial ++ [1]) = [1])
    (cubicPassed : sourceMonicGcd p cubicArray
      (initial ++ [1]) = [1])
    (divisionReturned : SchoofDivisionSource.divisionPolynomial p a b
      (2 * initial.length + 1) = some coefficients)
    (remainderZero :
      (sourceDivisionResult p initial coefficients 1 1 (by simp)).2 = [])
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
  obtain ⟨nonempty, accepted⟩ := accepted
  obtain ⟨_, leadingOne, encoding⟩ :=
    source_kernel_array_shape p initial
  exact source_checked_acceptance_returns_trace p a b largeField
    twoNonzero python initial cubicArray coefficients positive
    curveEncoding derivativePassed cubicPassed divisionReturned
    remainderZero (castCoefficients p (initial ++ [1]))
    nonempty leadingOne encoding residue accepted odd distinct

end Cryptopals.SEAElkiesSourceContext
