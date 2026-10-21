import SchoofFrobeniusInputValidity
import SchoofSplitCurveTransport

/-! A reached exception in the actual prepared attempt selects the exact
source factor/sign children. Input validity and the constant-pair property
of a signed component follow from preparation, rather than callbacks. -/
namespace Cryptopals.SchoofPreparedTraceFailure

open Polynomial
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofIntegerZeroTest
open Cryptopals.SchoofIntegerValidity
open Cryptopals.SchoofIntegerSplitRequest
open Cryptopals.SchoofIntegerLinearComponent
open Cryptopals.SchoofIntegerSplitInvariant
open Cryptopals.SchoofIntegerExceptions
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofTraceSplitSelection
open Cryptopals.SchoofFrobeniusPreparation
open Cryptopals.SchoofFrobeniusInputValidity

noncomputable def normalizedRoot (p : Nat) (reduce : List Int → List Int)
    (rawRoot : Option (List Int)) : Option (Polynomial (ZMod p)) :=
  rawRoot.map (fun root => poly p (reduce root))

theorem prepared_trace_failure (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K] (hom : ZMod p →+* K)
    (original : Polynomial (ZMod p)) (initial f : List Int) (host : Host p initial f)
    (reduce : List Int → List Int)
    (reduceValid : ∀ values, ArrayValid p initial.length (reduce values))
    (rawRoot : Option (List Int))
    (parentValid : Valid original (poly p f)
      ⟨poly p (initial ++ [1]), normalizedRoot p reduce rawRoot⟩)
    (originalSquarefree : Squarefree original)
    (parentCanonical : Cryptopals.SchoofIntBridge.normalizeFieldArray p
      (initial ++ [1]) = initial ++ [1])
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun value => host.model.norm value.constant value.timesY))
    (a : Int) (characteristic ell : Nat) (baseCurve : List Int)
    (value : Coordinate) (failed : (host.arithmetic cache).isZero value = none)
    (raised : traceScan (host.arithmetic cache) (curveA reduce a) characteristic ell
      (prepare p characteristic reduce baseCurve rawRoot).point
      (prepare p characteristic reduce baseCurve rawRoot).image
      (prepare p characteristic reduce baseCurve rawRoot).second = .split value failed)
    (twoNonzero : (2 : K) ≠ 0) (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p f * inverseF = poly p (initial ++ [1]) * quotientF + 1) :
    Nonempty { selection : Selection p initial value.constant value.timesY f
        (host.model.norm value.constant value.timesY) (normalizedRoot p reduce rawRoot) //
      Preserved original (poly p f)
        (selection.children p initial value.constant value.timesY f
          (host.model.norm value.constant value.timesY) (normalizedRoot p reduce rawRoot)
          parentCanonical parentValid.monic) } := by
  have degree := Cryptopals.SchoofIntBridge.normalized_modulus_isMonicOfDegree
    p initial 1 1 (by simp)
  have degreeEq : (poly p (initial ++ [1])).natDegree = initial.length := by
    simpa only [Cryptopals.SchoofIntBridge.normalized_polynomial_is_scaled,
      Int.cast_one, map_one, _root_.mul_one] using degree.natDegree_eq
  have positive : 0 < initial.length := by
    rw [← degreeEq]
    exact parentValid.positive
  have inputs := prepare_valid p initial.length characteristic positive reduce reduceValid baseCurve rawRoot
  apply trace_failure_selection p hom original initial f host (normalizedRoot p reduce rawRoot)
    parentValid originalSquarefree parentCanonical cache (curveA reduce a)
    (curveA_valid p initial.length reduce reduceValid a) characteristic ell
    (prepare p characteristic reduce baseCurve rawRoot).point
    (prepare p characteristic reduce baseCurve rawRoot).image
    (prepare p characteristic reduce baseCurve rawRoot).second
    inputs.1 inputs.2.1 inputs.2.2 _ value failed raised twoNonzero inverseF quotientF cubicCertificate
  intro root selected
  cases rawRoot with
  | none => simp [normalizedRoot] at selected
  | some raw =>
    exact ⟨curveA_constant reduce a, prepare_linear p characteristic reduce baseCurve raw⟩

end Cryptopals.SchoofPreparedTraceFailure
