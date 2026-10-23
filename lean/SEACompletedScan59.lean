import SEAElkiesAcceptedCheckedComparison
import SEAElkiesSelectedRootReturn
import SEAOrderedFailure59

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! Extract the actual checked transcripts from a completed scan even if
the host's final match-count test has not succeeded. This avoids assuming
the conclusion when proving that a genuine cyclic kernel has one match. -/
namespace Cryptopals.SEACompletedScan59

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesInstantiatedCallbacks SEAElkiesTotalCallbacks SEAElkiesPureGuards
open SEAElkiesSourceControlFlow SEAElkiesReachedTrajectory
open SEAElkiesLeafTranscript SEAElkiesSourceBranchTrace
open SEAElkiesSourceReturnReceipt SEAElkiesSourceComparisonVisits
open SEAElkiesCheckedAdvanceVisits SEAElkiesCheckedKernelVisits
open SEAElkiesAcceptedCheckedLeafTranscript

noncomputable def completedScan (p d : Nat) [Fact (Nat.Prime p)]
    {E : Type} [Field E] [IsAlgClosed E] (ctx : Context p E)
    (low : List (ZMod p)) (nonempty : low ≠ [])
    (component : RuntimeComponent (ZMod p)) :
    Except (RuntimeSplit ctx.curve component) (Option (List Nat)) :=
  scan d (fun i => kernelCall p ctx.curve component ctx.a low nonempty i.val)
    (fun pair => compare p ctx component pair)
    (fun i => advance p ctx component i.val) (List.finRange d) []

theorem completed_leaf_transcript (p d : Nat) [Fact (Nat.Prime p)]
    {E : Type} [Field E] [IsAlgClosed E] (ctx : Context p E)
    (b : ZMod p) (curveEq : ctx.curve = SchoofTorsionRing.cubic ctx.a b)
    (low : List (ZMod p)) (nonempty : low ≠ []) (leading : low.getLast nonempty = 1)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component) (normalized : RootNormalized component)
    (entries : List Nat) (scanned : completedScan p d ctx low nonempty component = .ok (some entries)) :
    SourceLeafTranscript ctx.a b component d low.dropLast.reverse := by
  constructor
  · intro steps bound
    have moved := scan_success_advance d
      (fun i => kernelCall p ctx.curve component ctx.a low nonempty i.val)
      (fun pair => compare p ctx component pair) (fun i => advance p ctx component i.val)
      (List.finRange d) [] entries ⟨steps,by omega⟩
      (nonfinal_mem_finRange_dropLast d steps bound) scanned
    have trace := advance_trace p ctx component valid normalized steps moved
    rw [← curveEq]
    exact trace
  · intro index
    have passed := scan_success_kernel d
      (fun i => kernelCall p ctx.curve component ctx.a low nonempty i.val)
      (fun pair => compare p ctx component pair) (fun i => advance p ctx component i.val)
      (List.finRange d) [] entries index (by simp) scanned
    have guarded : kernelGuard p ctx.curve component ctx.a low nonempty index.val = true :=
      Except.ok.inj (by simpa only [kernelCall] using passed)
    have zero := (kernelGuard_iff_zero p ctx.curve component ctx.a low nonempty index.val).mp guarded
    rw [← curveEq]
    simpa only [leading] using zero

theorem completed_comparison_trace (p d : Nat) [Fact (Nat.Prime p)]
    {E : Type} [Field E] [IsAlgClosed E] (ctx : Context p E)
    (low : List (ZMod p)) (nonempty : low ≠ [])
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component) (normalized : RootNormalized component)
    (entries : List Nat) (scanned : completedScan p d ctx low nonempty component = .ok (some entries))
    (candidate : Fin d × Bool) :
    SEAElkiesSourceSamePointTrace.SameTrace component.modulus ctx.curve
      (SEAElkiesFrobeniusOperand.hostFrobenius ctx.python component.modulus ctx.curve p
        (componentBase component))
      (SEAElkiesCandidateOperand.signedRaw component.modulus ctx.curve ctx.a
        (componentBase component) candidate)
      (observedBool (compare p ctx component candidate)) := by
  obtain ⟨pos,neg,positive,negative⟩ := scan_success_visits d
    (fun i => kernelCall p ctx.curve component ctx.a low nonempty i.val)
    (fun pair => compare p ctx component pair) (fun i => advance p ctx component i.val)
    (List.finRange d) [] entries candidate.1 (by simp) scanned
  rcases candidate with ⟨index,sign⟩
  cases sign with
  | false => simpa only [observedBool,negative] using
      compare_ok_trace p ctx component valid normalized (index,false) neg negative
  | true => simpa only [observedBool,positive] using
      compare_ok_trace p ctx component valid normalized (index,true) pos positive

set_option linter.style.haveILetI false in
theorem completed_cyclic_scan_returns_trace (p d : Nat)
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
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component) (normalized : RootNormalized component)
    (entries : List Nat) (scanned : completedScan p d ctx low nonempty component = .ok (some entries)) :
    ∃ scalar : Nat,
      SEAElkiesSignedScanLoop.sourceResult d (fun pair => observedBool (compare p ctx component pair)) = some scalar ∧
      (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2*d+1)) =
        (scalar : ZMod (2*d+1)) + (p : ZMod (2*d+1)) / (scalar : ZMod (2*d+1)) := by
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
  have curveEq' : ctx.curve = SchoofTorsionRing.cubic ctx.a (b : ZMod p) := by rw [aEq,curveEq]
  have leaf := completed_leaf_transcript p d ctx (b : ZMod p) curveEq' low nonempty leading
    component valid normalized entries scanned
  rw [aEq] at leaf
  apply SEAElkiesSelectedRootReturn.selected_root_leaf_scan_returns_trace p d a b
    component x y compatible' onCurve odd point rfl positive generator order pointNZ distinct
    ctx.original root full low.dropLast.reverse leaf ctx.python
    (fun pair => observedBool (compare p ctx component pair))
  intro candidate
  have trace := completed_comparison_trace p d ctx low nonempty component valid normalized entries scanned candidate
  simpa only [curveEq,aEq] using trace

end Cryptopals.SEACompletedScan59
