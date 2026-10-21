import SEAElkiesCheckedRootVisits

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! A checked accepted retry, a monic prime-order division factor,
and the source kernel guard together identify the entire cyclic kernel.
The proof covers every original kernel root through both split children,
not only the first successful leaf witness. -/
namespace Cryptopals.SEAElkiesCheckedCyclicKernel

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesReachedTrajectory SEAElkiesSourceControlFlow
open SEAElkiesHostRetryReturn SEAElkiesPureGuards
open SEAElkiesTotalCallbacks SEAElkiesInstantiatedCallbacks
open SEAElkiesCheckedRootVisits SEAElkiesBaseFieldAcceptance
open SEAElkiesCyclicKernel QuadraticTwistCount
open WeierstrassCurve.Affine

theorem accepted_identifies_cyclic_kernel (p : Nat) [Fact (Nat.Prime p)]
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    (ctx : Context p K) (b : ZMod p)
    [(shortCurve (ctx.hom ctx.a) (ctx.hom b)).IsElliptic]
    (curveEq : ctx.curve = SchoofTorsionRing.cubic ctx.a b)
    (d : Nat) (positive : 0 < d)
    (prime : Nat.Prime (2 * d + 1))
    (kernel : Polynomial (ZMod p)) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (kernelLow : List (ZMod p)) (nonempty : kernelLow ≠ [])
    (leadingOne : kernelLow.getLast nonempty = 1)
    (encoding : SchoofTorsionRing.fromCoefficients
      (kernelLow.dropLast.reverse.reverse ++ [1]) = kernel)
    (divides : kernel ∣
      (SchoofTorsionRing.shortCurve ctx.a b).preΨ
        ((2 * d + 1 : Nat) : Int))
    (valid : Valid ctx.original ctx.curve
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)))
    (normalized : RootNormalized
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)))
    (residue : Nat)
    (accepted : sourceRetryTrace ctx.curve
      (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun child index => kernelCall p ctx.curve child ctx.a
          kernelLow nonempty index.val)
        (fun child candidate => compare p ctx child candidate)
        (fun child index => advance p ctx child index.val))
      ⟨kernel, none⟩ = some residue) :
    ∃ point : (shortCurve (ctx.hom ctx.a) (ctx.hom b)).Point,
      addOrderOf point = 2 * d + 1 ∧
        kernel.map ctx.hom = cyclicKernel Point.xCoord point d := by
  apply accepted_base_field_witnesses_identify_cyclic_kernel
    ctx.hom ctx.a b ctx.twoNonzero d positive prime kernel monic degree
    kernelLow.dropLast.reverse encoding divides
  intro x y onCurve kernelRoot
  have curveEquation : y * y =
      (SchoofTorsionRing.cubic ctx.a b).eval₂ ctx.hom x := by
    have equation := onCurve.1
    rw [(shortCurve (ctx.hom ctx.a) (ctx.hom b)).equation_iff] at equation
    simpa [shortCurve, SchoofTorsionRing.cubic, pow_two] using equation
  have compatible :
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)).compatibleOver
        ctx.hom ctx.curve x y := by
    rw [curveEq]
    refine ⟨?_, ?_, trivial⟩
    · simpa only [Polynomial.eval_map] using kernelRoot
    · simpa [pow_two] using curveEquation
  exact accepted_root_visits p ctx b curveEq d kernelLow nonempty
    leadingOne ⟨kernel, none⟩ valid normalized residue accepted
    x y compatible

end Cryptopals.SEAElkiesCheckedCyclicKernel
