import SEACompletedScan59
import SEAVisitedKernelZero59
import Mathlib.FieldTheory.Perfect

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! A valid normalized component of a genuine rational prime-order kernel
cannot take either of the literal leaf's failed exits. Splits remain
possible and retain their separately proved strict-rank decrease. -/
namespace Cryptopals.SEACheckedNoFailure59

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesInstantiatedCallbacks SEAElkiesTotalCallbacks SEAElkiesPureGuards
open SEAElkiesSourceControlFlow SEAElkiesReachedTrajectory
open SEAElkiesLeafTranscript SEAElkiesIncrementalBaseChange
open SEAElkiesAcceptedCheckedLeafTranscript SEAElkiesComponentCallbackData
open SEACompletedScan59 SEAOrderedFailure59

private theorem generator_transport {E : Type} [Field E] [DecidableEq E]
    (C D : WeierstrassCurve.Affine E) [C.IsElliptic] [D.IsElliptic]
    (same : C = D) (P : C.Point) (d : Nat) :
    addOrderOf (same ▸ P) = addOrderOf P ∧
      SEAElkiesCyclicKernel.cyclicKernel WeierstrassCurve.Affine.Point.xCoord (same ▸ P) d =
        SEAElkiesCyclicKernel.cyclicKernel WeierstrassCurve.Affine.Point.xCoord P d := by
  cases same
  exact ⟨rfl,rfl⟩

theorem reached_kernel_guard_passes (p d : Nat) [Fact (Nat.Prime p)]
    {E : Type} [Field E] [IsAlgClosed E] [DecidableEq E]
    (ctx : Context p E) (b : ZMod p)
    (curveEq : ctx.curve = SchoofTorsionRing.cubic ctx.a b)
    [(QuadraticTwistCount.shortCurve (ctx.hom ctx.a) (ctx.hom b)).IsElliptic]
    (prime : Nat.Prime (2*d+1))
    (generator : (QuadraticTwistCount.shortCurve (ctx.hom ctx.a) (ctx.hom b)).Point)
    (order : addOrderOf generator = 2*d+1)
    (full : ctx.original.map ctx.hom =
      SEAElkiesCyclicKernel.cyclicKernel WeierstrassCurve.Affine.Point.xCoord generator d)
    (low : List (ZMod p)) (nonempty : low ≠ []) (leading : low.getLast nonempty = 1)
    (encoding : SchoofTorsionRing.fromCoefficients (low.dropLast ++ [1]) = ctx.original)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component) (normalized : RootNormalized component)
    (index : Fin d)
    (prior : ∀ previous : Fin d, previous.val < index.val → advance p ctx component previous.val = .ok ()) :
    kernelCall p ctx.curve component ctx.a low nonempty index.val = .ok true := by
  have visited : ∀ steps : Nat, steps ≤ index.val →
      VisitedIncremental component.modulus ctx.curve ctx.a (componentBase component) steps := by
    intro steps bound
    induction steps with
    | zero => trivial
    | succ steps ih =>
      exact ⟨ih (by omega),
        (advance_trace p ctx component valid normalized steps
          (prior ⟨steps,by omega⟩ (by change steps < index.val; omega))).visited⟩
  have cubic := inherited_cubic_certificate p ctx.original ctx.curve component valid
    ctx.inverseF ctx.originalQuotient ctx.cubicCertificate
  have valid' := valid
  have cubic' := (congrArg (fun C => C * ctx.inverseF) curveEq.symm).trans cubic
  rw [curveEq] at valid'
  have visited' := visited index.val le_rfl
  rw [curveEq] at visited'
  have separable : component.modulus.Separable :=
    PerfectField.separable_iff_squarefree.mpr
      (valid_squarefree ctx.original ctx.curve component valid ctx.originalSquarefree)
  have zero := SEAVisitedKernelZero59.cyclic_kernel_guard_zero ctx.hom ctx.a b ctx.twoNonzero
    d prime generator order ctx.original full component valid' separable ctx.inverseF
    (inheritedQuotient p ctx.original ctx.curve component valid ctx.originalQuotient)
    cubic' index.val index.isLt visited' low.dropLast.reverse (by simpa using encoding)
  have guarded : kernelGuard p ctx.curve component ctx.a low nonempty index.val = true := by
    apply (kernelGuard_iff_zero p ctx.curve component ctx.a low nonempty index.val).mpr
    simpa only [leading,curveEq] using zero
  simp only [kernelCall,guarded]

set_option linter.style.haveILetI false in
theorem actual_checked_attempt_ne_failed (p d : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime (2*d+1))]
    (a b : Int) {E : Type} [Field E] [IsAlgClosed E]
    [Algebra (ZMod p) E] [DecidableEq E] [CharP E p]
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (ctx : Context p E) (homEq : ctx.hom = algebraMap (ZMod p) E)
    (aEq : ctx.a = (a : ZMod p))
    (curveEq : ctx.curve = SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
    (positive : 0 < d) (odd : p%2=1) (distinct : (p : ZMod (2*d+1)) ≠ 0)
    (generator : (QuadraticTwistCount.shortCurve (a : E) (b : E)).Point)
    (order : addOrderOf generator = 2*d+1)
    (full : ctx.original.map (algebraMap (ZMod p) E) =
      SEAElkiesCyclicKernel.cyclicKernel WeierstrassCurve.Affine.Point.xCoord generator d)
    (low : List (ZMod p)) (nonempty : low ≠ []) (leading : low.getLast nonempty = 1)
    (encoding : SchoofTorsionRing.fromCoefficients (low.dropLast ++ [1]) = ctx.original)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component) (normalized : RootNormalized component) :
    attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
      (fun child i => kernelCall p ctx.curve child ctx.a low nonempty i.val)
      (fun child pair => compare p ctx child pair) (fun child i => advance p ctx child i.val)
      component ≠ .failed := by
  haveI : (QuadraticTwistCount.shortCurve (a : E) (b : E)).IsElliptic := by
    rw [← SchoofFrobeniusTransport.prime_curve_baseChange p a b]
    infer_instance
  haveI : (QuadraticTwistCount.shortCurve (ctx.hom ctx.a) (ctx.hom (b : ZMod p))).IsElliptic := by
    rw [homEq,aEq]
    simp only [map_intCast]
    rw [← SchoofFrobeniusTransport.prime_curve_baseChange p a b]
    infer_instance
  have curveEq' : ctx.curve = SchoofTorsionRing.cubic ctx.a (b : ZMod p) := by rw [aEq,curveEq]
  have same : QuadraticTwistCount.shortCurve (a : E) (b : E) =
      QuadraticTwistCount.shortCurve (ctx.hom ctx.a) (ctx.hom (b : ZMod p)) := by
    simp only [homEq,aEq,map_intCast]
  let generator' := same ▸ generator
  have transported := generator_transport _ _ same generator d
  have full' : ctx.original.map ctx.hom = SEAElkiesCyclicKernel.cyclicKernel
      WeierstrassCurve.Affine.Point.xCoord generator' d := by
    exact (congrArg (fun h : ZMod p →+* E => ctx.original.map h) homEq).trans
      (full.trans transported.2.symm)
  have order' : addOrderOf generator' = 2*d+1 := by
    exact transported.1.trans order
  have noNone := run_ne_none_of_reached_guards d
    (fun i => kernelCall p ctx.curve component ctx.a low nonempty i.val)
    (fun pair => compare p ctx component pair) (fun i => advance p ctx component i.val)
    (fun index prior => reached_kernel_guard_passes p d ctx (b : ZMod p) curveEq'
      (Fact.out : Nat.Prime (2*d+1)) generator' order' full' low nonempty leading encoding
      component valid normalized index prior)
    (by
      intro entries scanned
      obtain ⟨scalar,selected,_⟩ := completed_cyclic_scan_returns_trace p d a b ctx homEq aEq
        curveEq positive odd distinct generator order full low nonempty leading component
        valid normalized entries scanned
      exact completed_scan_singleton_of_result d _ _ _ entries scanned scalar selected)
  intro failed
  unfold attempt at failed
  cases ran : run d (orderCall ctx.curve component) (prepare ctx.curve component)
      (fun i => kernelCall p ctx.curve component ctx.a low nonempty i.val)
      (fun pair => compare p ctx component pair) (fun i => advance p ctx component i.val) with
  | error split => simp only [ran,reduceCtorEq] at failed
  | ok result =>
    cases result with
    | none => exact noNone ran
    | some scalar => simp only [ran,reduceCtorEq] at failed

end Cryptopals.SEACheckedNoFailure59
