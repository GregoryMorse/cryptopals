import SchoofPreparedTraceSuccess
import SchoofPreparedTraceFailure

/-! One prepared attempt for each handwritten host, with its actual reducer,
reduced cubic, positive cache and signed component. Geometry supplies only
the torsion order/Frobenius equation; it does not supply array arithmetic,
input meanings, or a valid-split callback. The fast-reducer dispatcher and
mutable cache execution are separate source-refinement obligations. -/
namespace Cryptopals.SchoofPreparedHost

open Polynomial
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofIntegerZeroTest
open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofIntegerOperations
open Cryptopals.SchoofIntegerValidity
open Cryptopals.SchoofIntegerSplitRequest
open Cryptopals.SchoofIntegerExceptions
open Cryptopals.SchoofIntegerSplitInvariant
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofTraceSplitSelection
open Cryptopals.SchoofFrobeniusPreparation
open Cryptopals.SchoofPreparedTraceFailure
open Cryptopals.QuadraticTwistCount

inductive Backend where
  | python
  | csharp

def reducer (backend : Backend) (p : Nat) (initial : List Int) : List Int → List Int :=
  match backend with
  | .python => pythonTorsionReduce p initial 1 1
  | .csharp => csharpTorsionReduce p initial 1 1

noncomputable def host (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) : Host p initial f :=
  match backend with
  | .python => pythonHost p initial f
  | .csharp => csharpHost p initial f

noncomputable def component (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (rawRoot : Option (List Int)) : RuntimeComponent (ZMod p) :=
  ⟨poly p (initial ++ [1]), normalizedRoot p (reducer backend p initial) rawRoot⟩

theorem reducer_valid (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (initial values : List Int) : ArrayValid p initial.length (reducer backend p initial values) := by
  cases backend with
  | python => exact ⟨pythonTorsionReduce_canonical p initial values 1 1,
      pythonTorsionReduce_length_le p initial values 1 1⟩
  | csharp => exact ⟨csharpTorsionReduce_canonical p initial values 1 1,
      csharpTorsionReduce_length_le p initial values 1 1⟩

theorem reducer_meaning (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] (hom : ZMod p →+* K) (initial : List Int) (x : K)
    (root : (poly p (initial ++ [1])).eval₂ hom x = 0) (values : List Int) :
    polyAt p hom x (reducer backend p initial values) = polyAt p hom x values := by
  have normalizedRoot : (Cryptopals.SchoofTorsionRing.fromCoefficients
      (castCoefficients p (normalizeIntegerCoefficients p (initial ++ [1]) 1))).eval₂ hom x = 0 := by
    simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using root
  cases backend with
  | python => exact pythonTorsionReduce_at_root p hom initial values 1 1 x (by simp) normalizedRoot
  | csharp => exact csharpTorsionReduce_at_root p hom initial values 1 1 x (by simp) normalizedRoot

theorem host_laws (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] (hom : ZMod p →+* K) (initial f : List Int)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun value => (host backend p initial f).model.norm value.constant value.timesY))
    (x y : K) (root : (poly p (initial ++ [1])).eval₂ hom x = 0)
    (curve : y * y = polyAt p hom x f) :
    Laws ((host backend p initial f).arithmetic cache) (integerPairAt p hom x y) := by
  cases backend with
  | python => exact pythonOps_laws p hom initial f cache x y root curve
  | csharp => exact csharpOps_laws p hom initial f cache x y root curve

theorem reducer_curve_difference (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int) :
    poly p (initial ++ [1]) ∣ poly p (reducer backend p initial f) - poly p f := by
  cases backend with
  | python => exact SchoofSplitCurveTransport.python_reduced_curve_difference p initial f
  | csharp => exact SchoofSplitCurveTransport.csharp_reduced_curve_difference p initial f

theorem reducer_polynomial (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (initial values : List Int) :
    poly p (reducer backend p initial values) = poly p values %ₘ poly p (initial ++ [1]) := by
  cases backend with
  | python =>
    simpa only [reducer, poly, normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using
      pythonTorsionReduce_correct p initial values 1 1 (by simp)
  | csharp =>
    simpa only [reducer, poly, normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one] using
      csharpTorsionReduce_correct p initial values 1 1 (by simp)

noncomputable def trace (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (initial baseCurve : List Int) (rawRoot : Option (List Int)) (a : Int) (ell : Nat)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun value => (host backend p initial (reducer backend p initial baseCurve)).model.norm
        value.constant value.timesY)) :
    Outcome ((host backend p initial (reducer backend p initial baseCurve)).arithmetic cache) (List Nat) :=
  let reduce := reducer backend p initial
  let inputs := prepare p p reduce baseCurve rawRoot
  traceScan ((host backend p initial (reduce baseCurve)).arithmetic cache)
    (curveA reduce a) p ell inputs.point inputs.image inputs.second

theorem trace_success (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    (hom : ZMod p →+* K) (initial baseCurve : List Int) (rawRoot : Option (List Int))
    (a b : Int) [(shortCurve (a : K) (b : K)).IsElliptic]
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun value => (host backend p initial (reducer backend p initial baseCurve)).model.norm
        value.constant value.timesY))
    (x y : K) (onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y)
    (compatible : (component backend p initial rawRoot).compatibleOver hom (poly p baseCurve) x y)
    (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0) (ell actual : Nat)
    (pointOrder : addOrderOf (WeierstrassCurve.Affine.Point.some x y onCurve) = ell)
    (actualBound : actual < ell)
    (traceEquation :
      SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
          (SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
            (WeierstrassCurve.Affine.Point.some x y onCurve)) +
        p • WeierstrassCurve.Affine.Point.some x y onCurve =
        actual • SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
          (WeierstrassCurve.Affine.Point.some x y onCurve))
    (result : List Nat)
    (returned : trace backend p initial baseCurve rawRoot a ell cache = .returned result) :
    result = [actual] := by
  have meaning := reducer_meaning backend p hom initial x compatible.1
  have curve : y * y = polyAt p hom x baseCurve := by
    simpa only [pow_two] using compatible.2.1
  have localCurve : y * y = polyAt p hom x (reducer backend p initial baseCurve) := by
    rw [meaning]
    exact curve
  have rootMeaning : ∀ root, rawRoot = some root → polyAt p hom x root = y := by
    intro root selected
    have stored := compatible.2.2
    simp only [component, normalizedRoot, selected, Option.map_some] at stored
    exact (meaning root).symm.trans stored
  exact SchoofPreparedTraceSuccess.prepared_trace_success p hom a b x y onCurve
    ((host backend p initial (reducer backend p initial baseCurve)).arithmetic cache)
    (host_laws backend p hom initial _ cache x y compatible.1 localCurve)
    (reducer backend p initial) baseCurve rawRoot meaning rootMeaning odd curve twoNonzero
    ell actual pointOrder actualBound traceEquation result returned

/-- The same reached attempt supplies the actual local source selection,
transported to the fixed curve used by recursive retry. -/
theorem trace_failure_global (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K] (hom : ZMod p →+* K)
    (original : Polynomial (ZMod p)) (initial baseCurve : List Int)
    (rawRoot : Option (List Int))
    (parentValid : Valid original (poly p baseCurve) (component backend p initial rawRoot))
    (originalSquarefree : Squarefree original)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (a : Int) (ell : Nat)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun value => (host backend p initial (reducer backend p initial baseCurve)).model.norm
        value.constant value.timesY))
    (value : Coordinate)
    (failed : ((host backend p initial (reducer backend p initial baseCurve)).arithmetic cache).isZero
      value = none)
    (raised : trace backend p initial baseCurve rawRoot a ell cache = .split value failed)
    (twoNonzero : (2 : K) ≠ 0) (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p (reducer backend p initial baseCurve) * inverseF =
      poly p (initial ++ [1]) * quotientF + 1) :
    Nonempty { selection : Selection p initial value.constant value.timesY
        (reducer backend p initial baseCurve)
        ((host backend p initial (reducer backend p initial baseCurve)).model.norm value.constant value.timesY)
        (normalizedRoot p (reducer backend p initial) rawRoot) //
      Preserved original (poly p baseCurve)
        (SchoofSplitCurveTransport.transport _ _ (component backend p initial rawRoot)
          (selection.children p initial value.constant value.timesY _ _ _ parentCanonical parentValid.monic)
          (reducer_curve_difference backend p initial baseCurve)) } := by
  have difference := reducer_curve_difference backend p initial baseCurve
  have localValid := SchoofSplitCurveTransport.local_parent_valid original _ _
    (component backend p initial rawRoot) parentValid difference
  obtain ⟨selection, _⟩ := prepared_trace_failure p hom original initial
    (reducer backend p initial baseCurve) (host backend p initial (reducer backend p initial baseCurve))
    (reducer backend p initial) (reducer_valid backend p initial) rawRoot localValid
    originalSquarefree parentCanonical cache a p ell baseCurve value failed raised
    twoNonzero inverseF quotientF cubicCertificate
  exact ⟨⟨selection, SchoofSplitCurveTransport.selection_global_preserved_from_fixed
    p original (poly p baseCurve) initial value.constant value.timesY _ _ _
    parentCanonical parentValid difference selection⟩⟩

end Cryptopals.SchoofPreparedHost
