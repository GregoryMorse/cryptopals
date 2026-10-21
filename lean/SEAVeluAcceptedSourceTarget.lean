import SEAVeluExtensionSourceTarget
import SEAElkiesSourceFactorAcceptance

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! An accepted source-shaped Elkies kernel identifies an actual cyclic
kernel over the algebraic closure. Its independently recomputed integer
Newton target therefore maps to the complete extension-field root sums. -/
namespace Cryptopals.SEAVeluAcceptedSourceTarget

open Polynomial
open SchoofTorsionRing (fromCoefficients)
open SchoofIntBridge SchoofDivisionSource
open SEAElkiesSourceBranchTrace SchoofSplitTermination
open SEAElkiesSourceFactorAcceptance SEAElkiesCyclicKernel
open SEAVeluSourceArrayHead SEAVeluTargetMap
open SEAVeluIntegerTargetBridge SEAVeluExtensionSourceTarget
open WeierstrassCurve.Affine

theorem accepted_source_extension_target_matches_kernel_sums
    (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (largeField : 3 < p)
    {E : Type} [Field E] [DecidableEq E] [IsAlgClosed E]
    (hom : ZMod p →+* E)
    [(QuadraticTwistCount.shortCurve (hom (a : ZMod p)) (hom (b : ZMod p))).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (initial : List Int) (positive : 0 < initial.length)
    (prime : Nat.Prime (2 * initial.length + 1))
    (coefficients : List Int)
    (divisionReturned : divisionPolynomial p a b
      (2 * initial.length + 1) = some coefficients)
    (remainderZero :
      (sourceDivisionResult p initial coefficients 1 1
        (by simp)).2 = [])
    (attempt : ∀ component : RuntimeComponent (ZMod p),
      RuntimeAttempt (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        component)
    (leafTranscript : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
        SourceLeafTranscript (a : ZMod p) (b : ZMod p) component
          initial.length (castCoefficients p initial).reverse)
    (residue : Nat)
    (accepted : retryTrace
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) attempt
        ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩ =
          some residue) :
    ∃ P : (QuadraticTwistCount.shortCurve
      (hom (a : ZMod p)) (hom (b : ZMod p))).Point,
      addOrderOf P = 2 * initial.length + 1 ∧
        let e := Point.equivBaseChangeSelf
          (QuadraticTwistCount.shortCurve
            (hom (a : ZMod p)) (hom (b : ZMod p)))
        let roots := (Finset.univ.toList : List (Fin initial.length)).map
          (fun i => Point.xCoord (halfPoint (e P) initial.length i))
        mapTarget hom
            (castTarget p (integerTarget p a b (initial ++ [1]))) =
          (hom (a : ZMod p) - 5 *
            (6 * (roots.map (fun u => u ^ 2)).sum +
              2 * hom (a : ZMod p) * initial.length),
           hom (b : ZMod p) - 7 *
            (10 * (roots.map (fun u => u ^ 3)).sum +
              6 * hom (a : ZMod p) * roots.sum +
              4 * hom (b : ZMod p) * initial.length),
           roots.sum) := by
  obtain ⟨P, order, equal⟩ :=
    accepted_source_kernel_array_identifies_cyclic_kernel
      p a b largeField hom twoNonzero initial positive prime
      coefficients divisionReturned remainderZero attempt leafTranscript
      residue accepted
  refine ⟨P, order, ?_⟩
  have denotation :
      listPolynomial (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p (initial ++ [1])) := rfl
  have closure : ∀ i : Fin initial.length,
      ((listPolynomial (castCoefficients p (initial ++ [1]))).map hom).eval
        (Point.xCoord (halfPoint P initial.length i)) = 0 := by
    intro i
    rw [denotation, equal]
    simp only [cyclicKernel, Polynomial.eval_prod, Polynomial.eval_sub,
      Polynomial.eval_X, Polynomial.eval_C, Finset.prod_eq_zero_iff,
      Finset.mem_univ, true_and]
    exact ⟨i, sub_self _⟩
  exact checked_extension_target_from_integer_array
    p a b initial hom P order closure

end Cryptopals.SEAVeluAcceptedSourceTarget
