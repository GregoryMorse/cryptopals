import SEAVeluKernelDescent
import SEAElkiesSourceFactorAcceptance
import SEAElkiesKernelIdentification

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The host-shaped accepted Elkies source checks produce a complete kernel
over an extension. Its polynomial was constructed over the base field, so the
actual quotient has coefficients in that field by Galois descent. -/
namespace Cryptopals.SEAVeluAcceptedKernelDescent

open Polynomial
open SchoofTorsionRing (fromCoefficients)
open SchoofIntBridge SchoofDivisionSource
open SEAElkiesSourceBranchTrace SchoofSplitTermination
open SEAElkiesSourceFactorAcceptance SEAElkiesCyclicKernel
open SEAElkiesKernelIdentification SEAVeluKernelDescent
open WeierstrassCurve.Affine

theorem accepted_source_quotient_descends
    (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (largeField : 3 < p)
    {E : Type} [Field E] [DecidableEq E] [IsAlgClosed E]
    [Algebra (ZMod p) E] [IsGalois (ZMod p) E]
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    [(QuadraticTwistCount.shortCurve
      (algebraMap (ZMod p) E (a : ZMod p))
      (algebraMap (ZMod p) E (b : ZMod p))).IsElliptic]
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
    let C := QuadraticTwistCount.shortCurve
      (algebraMap (ZMod p) E (a : ZMod p))
      (algebraMap (ZMod p) E (b : ZMod p))
    ∃ P : C.Point,
      ∃ order : addOrderOf P = 2 * initial.length + 1,
      let e := Point.equivBaseChangeSelf C
      letI := cyclicFintype (e P) initial.length (by simpa using order)
      ∃ V : WeierstrassCurve (ZMod p),
        V⁄E = veluCurve C
          (AddSubgroup.zmultiples (e P)) := by
  let W := QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)
  let f := algebraMap (ZMod p) E
  obtain ⟨P, order, kernel⟩ :=
    accepted_source_kernel_array_identifies_cyclic_kernel
      p a b largeField f twoNonzero initial positive prime
      coefficients divisionReturned remainderZero attempt leafTranscript
      residue accepted
  have curve : (W⁄E).toAffine =
      QuadraticTwistCount.shortCurve (f (a : ZMod p)) (f (b : ZMod p)) := by
    ext <;> simp [W, QuadraticTwistCount.shortCurve,
      WeierstrassCurve.baseChange]
  refine ⟨P, order, ?_⟩
  exact cyclic_quotient_descends_of_curve_eq W
    (QuadraticTwistCount.shortCurve (f (a : ZMod p)) (f (b : ZMod p)))
    curve P initial.length order
    (fromCoefficients (castCoefficients p (initial ++ [1])))
    kernel (abscissa_fibers (f (a : ZMod p)) (f (b : ZMod p)))

end Cryptopals.SEAVeluAcceptedKernelDescent
