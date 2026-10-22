import SEACyclicQuotientDescent59
import SEAElkiesCheckedCyclicKernel

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The actual checked Elkies retry identifies an entire rational cyclic
kernel. Its quotient target therefore descends to the base field, even
when no nonzero point of that kernel is rational. This does not presume
that the eta proposal succeeds or identifies every modular-fiber root. -/
namespace Cryptopals.SEAElkiesDescendedSource59

open Polynomial QuadraticTwistCount
open SEAElkiesCyclicKernel SEARationalKernelQuotient59 SEACyclicQuotientDescent59
open SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesInstantiatedCallbacks SEAElkiesReachedTrajectory
open SEAElkiesSourceControlFlow SEAElkiesHostRetryReturn SEAElkiesPureGuards
open SEAElkiesTotalCallbacks
open WeierstrassCurve WeierstrassCurve.Affine TauCeti

/-- A rational cyclic kernel contains a genuine signed Frobenius
eigenvector over the algebraic closure. Its eigenvalue is nonzero and
determines the actual curve trace; no rational generator is assumed. -/
theorem rational_kernel_has_signed_eigenvalue
    (p d : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime (2 * d + 1))]
    [DecidableEq (SEACyclicKernelFrobenius59.Ω p)]
    (W : WeierstrassCurve (ZMod p)) [W.IsElliptic]
    (P : (W⁄(SEACyclicKernelFrobenius59.Ω p)).toAffine.Point)
    (order : addOrderOf P = 2 * d + 1)
    (base : (ZMod p)[X])
    (encoding : base.map (algebraMap (ZMod p) (SEACyclicKernelFrobenius59.Ω p)) =
      cyclicKernel Point.xCoord P d)
    (distinct : (p : ZMod (2 * d + 1)) ≠ 0) :
    ∃ scalar : Int,
      SEACyclicKernelFrobenius59.pointFrobenius p W P = scalar • P ∧
      (scalar : ZMod (2 * d + 1)) ≠ 0 ∧
      (W.frobeniusTrace : ZMod (2 * d + 1)) =
        (scalar : ZMod (2 * d + 1)) +
          (p : ZMod (2 * d + 1)) / (scalar : ZMod (2 * d + 1)) := by
  let f := SEACyclicKernelFrobenius59.pointFrobenius p W
  have stable := (SEACyclicKernelFrobenius59.kernel_descends_iff
    p W P d order).mp ⟨base, encoding⟩
  have image : f P ∈ AddSubgroup.zmultiples P := by
    rw [← stable]
    exact ⟨P, ⟨1, by simp⟩, rfl⟩
  obtain ⟨scalar, equal⟩ := image
  have eigen : f P = scalar • P := equal.symm
  have characteristic : f (f P) + p • P = W.frobeniusTrace • f P := by
    have homEqual : (SEACyclicKernelFrobenius59.gamma p).toAlgHom =
        FiniteField.frobeniusAlgHom (ZMod p) (SEACyclicKernelFrobenius59.Ω p) := by
      ext value
      rfl
    have action (Q : (W⁄(SEACyclicKernelFrobenius59.Ω p)).toAffine.Point) :
        f Q = Point.map
          (FiniteField.frobeniusAlgHom (ZMod p) (SEACyclicKernelFrobenius59.Ω p)) Q := by
      change Multiplicative.toAdd
        (W.pointGaloisAction (SEACyclicKernelFrobenius59.gamma p)) Q = _
      rw [WeierstrassCurve.pointGaloisAction_apply]
      exact congrArg (fun hom => Point.map hom Q) homEqual
    have h := SchoofGeneralFrobenius.coordinate_characteristic W P
    simpa only [action, Nat.card_eq_fintype_card, ZMod.card] using h
  have polynomial := SEAElkiesEigenvalue.eigenvalue_polynomial
    f.toAddMonoidHom P (2 * d + 1) p W.frobeniusTrace scalar
    order eigen characteristic
  have nonzero : (scalar : ZMod (2 * d + 1)) ≠ 0 := by
    intro zero
    simp only [zero, zero_pow (by decide : 2 ≠ 0), zero_add, mul_zero,
      sub_zero] at polynomial
    exact distinct polynomial
  exact ⟨scalar, eigen, nonzero,
    SEAElkiesEigenvalue.trace_from_signed_eigenvalue f.toAddMonoidHom P
      (2 * d + 1) p W.frobeniusTrace scalar order eigen characteristic distinct⟩

theorem checked_source_supplies_descended_quotient
    (p : Nat) [Fact (Nat.Prime p)]
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [IsGalois (ZMod p) K]
    (ctx : Context p K) (b : ZMod p)
    [(shortCurve ctx.a b).IsElliptic]
    (homEq : ctx.hom = algebraMap (ZMod p) K)
    (curveEq : ctx.curve = SchoofTorsionRing.cubic ctx.a b)
    (d : Nat) (positive : 0 < d) (prime : Nat.Prime (2 * d + 1))
    (kernel : (ZMod p)[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (kernelLow : List (ZMod p)) (nonempty : kernelLow ≠ [])
    (leadingOne : kernelLow.getLast nonempty = 1)
    (encoding : SchoofTorsionRing.fromCoefficients
      (kernelLow.dropLast.reverse.reverse ++ [1]) = kernel)
    (divides : kernel ∣
      (SchoofTorsionRing.shortCurve ctx.a b).preΨ ((2 * d + 1 : Nat) : Int))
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
    ∃ P : ((shortCurve ctx.a b)⁄K).toAffine.Point,
      addOrderOf P = 2 * d + 1 ∧
      kernel.map (algebraMap (ZMod p) K) = cyclicKernel Point.xCoord P d ∧
      ∃ V : WeierstrassCurve (ZMod p), V.IsElliptic ∧
        ∃ phi : Isogeny (shortCurve ctx.a b).toAffine V.toAffine,
          phi.degree = 2 * d + 1 ∧
          (phi.map (algebraMap (ZMod p) K)).ker = AddSubgroup.zmultiples
            (Point.equivBaseChangeSelf ((shortCurve ctx.a b)⁄K).toAffine P) ∧
          Algebra.IsSeparable phi.fieldPullback.fieldRange
            (shortCurve ctx.a b).toAffine.FunctionField := by
  have curveCast : ((shortCurve ctx.a b)⁄K).toAffine =
      shortCurve (ctx.hom ctx.a) (ctx.hom b) := by
    ext <;> simp [homEq, shortCurve, WeierstrassCurve.baseChange]
  have mappedSmooth : (shortCurve (ctx.hom ctx.a) (ctx.hom b)).IsElliptic :=
    Eq.mp (congrArg WeierstrassCurve.IsElliptic curveCast) inferInstance
  let _ := mappedSmooth
  have source := SEAElkiesCheckedCyclicKernel.accepted_identifies_cyclic_kernel
    p ctx b curveEq d positive prime kernel monic degree kernelLow nonempty
    leadingOne encoding divides valid normalized residue accepted
  let property (C : WeierstrassCurve.Affine K) : Prop :=
    ∃ P : C.Point, addOrderOf P = 2 * d + 1 ∧
      kernel.map ctx.hom = cyclicKernel Point.xCoord P d
  have converted : property ((shortCurve ctx.a b)⁄K).toAffine :=
    Eq.mpr (congrArg property curveCast) source
  obtain ⟨P, order, full⟩ := converted
  rw [homEq] at full
  obtain ⟨V, smooth, phi, actualDegree, separable, actualKernel⟩ :=
    rational_kernel_supplies_base_isogeny (shortCurve ctx.a b) P d order kernel full
  exact ⟨P, order, full, V, smooth, phi, actualDegree, actualKernel, separable⟩

end Cryptopals.SEAElkiesDescendedSource59
