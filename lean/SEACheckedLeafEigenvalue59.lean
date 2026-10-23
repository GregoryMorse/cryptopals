import SEACheckedNoFailure59
import SEAElkiesAcceptedCheckedComparison

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! Every completed checked leaf returns the same signed eigenvalue of
the original cyclic subgroup. Equality of trace formulas alone would not
establish this: lambda and p/lambda can yield the same trace. -/
namespace Cryptopals.SEACheckedLeafEigenvalue59

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesInstantiatedCallbacks SEAElkiesTotalCallbacks SEAElkiesPureGuards
open SEAElkiesSourceControlFlow SEAElkiesReachedTrajectory
open SEAElkiesLeafTranscript SEAElkiesSourceReturnReceipt SEAElkiesSourceComparisonVisits
open SEAElkiesSignedScan SEAElkiesSignedScanLoop SEACompletedScan59
open SEAElkiesFrobeniusOperand SEAElkiesCandidateOperand SEAElkiesSourceSamePointTrace
open SEAElkiesSamePointBaseChange

theorem source_result_has_hit (d scalar : Nat) (compare : Fin d × Bool → Bool)
    (selected : sourceResult d compare = some scalar) :
    ∃ candidate : Fin d × Bool, compare candidate = true ∧ signedScalar d candidate = scalar := by
  have member : scalar ∈ sourceMatches d compare := by
    unfold sourceResult at selected
    split at selected
    · rename_i value equal
      have same : value = scalar := Option.some.inj selected
      simp only [equal,same,List.mem_singleton]
    · cases selected
  obtain ⟨candidate,filtered,same⟩ := List.mem_map.mp member
  exact ⟨candidate,(List.mem_filter.mp filtered).2,same⟩

set_option linter.style.haveILetI false in
theorem completed_comparison_exact (p d : Nat) [Fact (Nat.Prime p)]
    (a b : Int) {E : Type} [Field E] [IsAlgClosed E]
    [Algebra (ZMod p) E] [DecidableEq E] [CharP E p]
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (ctx : Context p E) (aEq : ctx.a = (a : ZMod p))
    (curveEq : ctx.curve = SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
    (odd : p%2=1) (low : List (ZMod p)) (nonempty : low ≠ []) (leading : low.getLast nonempty = 1)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component) (normalized : RootNormalized component)
    (entries : List Nat) (scanned : completedScan p d ctx low nonempty component = .ok (some entries))
    (x y : E)
    (compatible : component.compatibleOver (algebraMap (ZMod p) E)
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) x y)
    (onCurve : (QuadraticTwistCount.shortCurve (a : E) (b : E)).Nonsingular x y)
    (candidate : Fin d × Bool) :
    observedBool (compare p ctx component candidate) = true ↔
      SchoofFrobeniusPoint.shortCurveFrobenius a b p
        (SchoofProjectiveScale.decoded (SchoofProjectiveScale.affineCertified (a : E) (b : E) x y onCurve)) =
      signedHalf (SchoofProjectiveScale.decoded
        (SchoofProjectiveScale.affineCertified (a : E) (b : E) x y onCurve)) d candidate := by
  haveI : (QuadraticTwistCount.shortCurve (a : E) (b : E)).IsElliptic := by
    rw [← SchoofFrobeniusTransport.prime_curve_baseChange p a b]
    infer_instance
  have curveEq' : ctx.curve = SchoofTorsionRing.cubic ctx.a (b : ZMod p) := by rw [aEq,curveEq]
  have leaf := completed_leaf_transcript p d ctx (b : ZMod p) curveEq' low nonempty leading
    component valid normalized entries scanned
  rw [aEq] at leaf
  have operands := SEAElkiesCandidateInt.component_signed_operands_int p a b ctx.twoNonzero
    component x y compatible onCurve d leaf.toLeaf.1
  have frobenius := component_hostFrobenius_receipt p a b component odd x y compatible onCurve ctx.python
  have sourceTrace := completed_comparison_trace p d ctx low nonempty component valid normalized entries scanned candidate
  have sourceTrace' : SameTrace component.modulus
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
      (hostFrobenius ctx.python component.modulus
        (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) p (componentBase component))
      (signedRaw component.modulus (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        (a : ZMod p) (componentBase component) candidate)
      (observedBool (compare p ctx component candidate)) := by simpa only [curveEq,aEq] using sourceTrace
  have decoded := SameTrace.decodedHom_iff (algebraMap (ZMod p) E) component.modulus
    (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) (a : E) (b : E) x y compatible.1
    (by simpa only [pow_two] using compatible.2.1) _ _
    (SchoofProjectiveScale.frobeniusCertified a b p x y onCurve)
    (signedCertified (a : E) (b : E) ctx.twoNonzero
      (SchoofProjectiveScale.affineCertified (a : E) (b : E) x y onCurve) candidate)
    frobenius.1 (operands.1 candidate) _ sourceTrace'
  rw [frobenius.2,operands.2 candidate] at decoded
  exact decoded

set_option linter.style.haveILetI false in
theorem completed_scalar_eq_common_eigenvalue (p d : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime (2*d+1))]
    (a b : Int) {E : Type} [Field E] [IsAlgClosed E]
    [Algebra (ZMod p) E] [DecidableEq E] [CharP E p]
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (ctx : Context p E) (homEq : ctx.hom = algebraMap (ZMod p) E)
    (aEq : ctx.a = (a : ZMod p))
    (curveEq : ctx.curve = SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
    (odd : p%2=1)
    (generator : (QuadraticTwistCount.shortCurve (a : E) (b : E)).Point)
    (order : addOrderOf generator = 2*d+1)
    (full : ctx.original.map (algebraMap (ZMod p) E) =
      SEAElkiesCyclicKernel.cyclicKernel WeierstrassCurve.Affine.Point.xCoord generator d)
    (expected : Fin (2*d+1))
    (eigen : ∀ Q : (QuadraticTwistCount.shortCurve (a : E) (b : E)).Point, Q ≠ 0 →
      ctx.original.eval₂ (algebraMap (ZMod p) E) (WeierstrassCurve.Affine.Point.xCoord Q) = 0 →
      SchoofFrobeniusPoint.shortCurveFrobenius a b p Q = (expected.val : Int) • Q)
    (low : List (ZMod p)) (nonempty : low ≠ []) (leading : low.getLast nonempty = 1)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component) (normalized : RootNormalized component)
    (entries : List Nat) (scanned : completedScan p d ctx low nonempty component = .ok (some entries))
    (scalar : Nat)
    (selected : sourceResult d (fun pair => observedBool (compare p ctx component pair)) = some scalar) :
    scalar = expected.val := by
  haveI : (QuadraticTwistCount.shortCurve (a : E) (b : E)).IsElliptic := by
    rw [← SchoofFrobeniusTransport.prime_curve_baseChange p a b]
    infer_instance
  obtain ⟨x,y,compatible⟩ := geometric_nonempty ctx.hom ctx.original ctx.curve component valid
  have compatible' := compatible
  rw [homEq,curveEq] at compatible'
  have onCurve : (QuadraticTwistCount.shortCurve (a : E) (b : E)).Nonsingular x y := by
    apply (QuadraticTwistCount.shortCurve (a : E) (b : E)).equation_iff_nonsingular.mp
    rw [(QuadraticTwistCount.shortCurve (a : E) (b : E)).equation_iff]
    have equation := compatible'.2.1
    simp only [SchoofTorsionRing.cubic,Polynomial.eval₂_add,Polynomial.eval₂_mul,
      Polynomial.eval₂_pow,Polynomial.eval₂_X,Polynomial.eval₂_C] at equation
    simp only [map_intCast] at equation
    simpa [QuadraticTwistCount.shortCurve] using equation
  let point := SchoofProjectiveScale.decoded
    (SchoofProjectiveScale.affineCertified (a : E) (b : E) x y onCurve)
  have pointNZ : point ≠ 0 := by simp [point,SchoofProjectiveScale.decoded_affineCertified]
  have root : ctx.original.eval₂ (algebraMap (ZMod p) E)
      (WeierstrassCurve.Affine.Point.xCoord point) = 0 := by
    have originalRoot := original_root ctx.hom ctx.original ctx.curve component valid x compatible.1
    simpa only [point,SchoofProjectiveScale.decoded_affineCertified,
      WeierstrassCurve.Affine.Point.xCoord_some,homEq] using originalRoot
  have pointOrder := (SEAElkiesSelectedRoot.selected_root_generates_full_kernel p d a b
    generator point order ctx.original full pointNZ root).1
  obtain ⟨candidate,hit,scalarEq⟩ := source_result_has_hit d scalar _ selected
  have matched := (completed_comparison_exact p d a b ctx aEq curveEq odd low nonempty leading
    component valid normalized entries scanned x y compatible' onCurve candidate).mp hit
  have same : signedScalar d candidate • point = expected.val • point := by
    rw [← signedHalf_eq_scalar point d pointOrder candidate]
    exact matched.symm.trans (by simpa only [natCast_zsmul] using eigen point pointNZ root)
  have equal := nsmul_injOn_Iio_addOrderOf (x := point)
    (by rw [pointOrder]; exact (signedScalar_range d candidate).2)
    (by rw [pointOrder]; exact expected.isLt) same
  exact scalarEq.symm.trans equal

end Cryptopals.SEACheckedLeafEigenvalue59
