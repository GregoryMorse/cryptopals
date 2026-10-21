import SEAElkiesBaseFieldAcceptance
import SchoofRetryController

set_option autoImplicit false

/-! Compose the certified adaptive factor/sign split controller with
incremental kernel receipts at its successful leaves. -/
namespace Cryptopals.SEAElkiesRetryAcceptance

universe u

open Polynomial QuadraticTwistCount WeierstrassCurve.Affine
open SchoofSplitTermination SEAElkiesBaseFieldAcceptance
open SEAElkiesCyclicKernel
open SchoofTorsionRing (cubic fromCoefficients)

theorem retryTrace_leaf_property_over
    {F E : Type u} [Field F] [Field E]
    (hom : F →+* E) (f : F[X])
    (attempt : ∀ component : RuntimeComponent F, RuntimeAttempt f component)
    (property : E → E → Prop)
    (leafProperty : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
        ∀ x y, component.compatibleOver hom f x y → property x y)
    (component : RuntimeComponent F) (residue : Nat)
    (returned : retryTrace f attempt component = some residue)
    (x y : E) (compatible : component.compatibleOver hom f x y) :
    property x y := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
      cases hstep : attempt component with
      | failed => simp [retryTrace, hstep] at returned
      | result answer =>
          exact leafProperty component answer hstep x y compatible
      | split children =>
          obtain ⟨leftResult, rightResult⟩ :=
            (retryTrace_split_iff f attempt component children residue hstep).mp
              returned
          rcases children.coversOver hom x y compatible with leftPoint | rightPoint
          · exact ih children.left children.leftSmaller leftResult leftPoint
          · exact ih children.right children.rightSmaller rightResult rightPoint

theorem accepted_retry_witnesses_identify_cyclic_kernel
    {F : Type} {E : Type} [Field F] [Field E]
    [DecidableEq F] [DecidableEq E] [IsAlgClosed E]
    (hom : F →+* E) (a b : F)
    [(shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (d : Nat) (positive : 0 < d) (prime : Nat.Prime (2 * d + 1))
    (kernel : F[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (lowerDescending : List F)
    (encoding : fromCoefficients (lowerDescending.reverse ++ [1]) = kernel)
    (divides : kernel ∣
      (SchoofTorsionRing.shortCurve a b).preΨ
        ((2 * d + 1 : Nat) : Int))
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt (cubic a b) component)
    (leafReceipts : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
      ∀ x y : E, component.compatibleOver hom (cubic a b) x y →
        (shortCurve (hom a) (hom b)).Nonsingular x y →
        (kernel.map hom).eval x = 0 →
        IncrementalVisits hom a b lowerDescending d x y)
    (residue : Nat)
    (returned : retryTrace (cubic a b) attempt
      ⟨kernel, none⟩ = some residue) :
    ∃ P : (shortCurve (hom a) (hom b)).Point,
      addOrderOf P = 2 * d + 1 ∧
        kernel.map hom = cyclicKernel Point.xCoord P d := by
  apply accepted_base_field_witnesses_identify_cyclic_kernel
    hom a b twoNonzero d positive prime kernel monic degree
      lowerDescending encoding divides
  intro x y onCurve kernelRoot
  have curveEquation : y * y = (cubic a b).eval₂ hom x := by
    have h := onCurve.1
    rw [(shortCurve (hom a) (hom b)).equation_iff] at h
    simpa [shortCurve, cubic, pow_two] using h
  have compatible :
      (⟨kernel, none⟩ : RuntimeComponent F).compatibleOver
        hom (cubic a b) x y := by
    refine ⟨?_, ?_, trivial⟩
    · simpa only [Polynomial.eval_map] using kernelRoot
    · simpa [pow_two] using curveEquation
  have transferred := retryTrace_leaf_property_over hom (cubic a b) attempt
    (fun x y =>
      (shortCurve (hom a) (hom b)).Nonsingular x y →
      (kernel.map hom).eval x = 0 →
      IncrementalVisits hom a b lowerDescending d x y)
    (by intro component leafResidue leafResult x y compatible
        exact leafReceipts component leafResidue leafResult x y compatible)
    ⟨kernel, none⟩ residue returned x y compatible
  exact transferred onCurve kernelRoot

end Cryptopals.SEAElkiesRetryAcceptance
