import SchoofSourceComponentEncoding
import SchoofSignedRootGuards

/-! Compose the prepared source scan, its actual factor/sign selection,
component reconstruction and finite retry controller. The remaining inputs
are explicit elliptic-curve mathematics and the initial cubic-unit
certificate, not source-correctness or valid-split callbacks. This is the
manual-reducer functional model; fast dispatch and mutable execution must
refine it separately. -/
namespace Cryptopals.SchoofSourceRetry

open Polynomial
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofSplitComplexity
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofIntegerSplitInvariant
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofPreparedHost
open Cryptopals.SchoofSourceArrayEncoding
open Cryptopals.SchoofSourceComponentEncoding
open Cryptopals.QuadraticTwistCount

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

/-- Mathematical data on the original torsion roots. No statement about
the source arrays, scan, splitting, or recursive controller occurs here. -/
def Geometry (p : Nat) [Fact (Nat.Prime p)] [CharP K p] (hom : ZMod p →+* K)
    (original : Polynomial (ZMod p)) (baseCurve : List Int) (a b : Int)
    [(shortCurve (a : K) (b : K)).IsElliptic] (ell actual : Nat) : Prop :=
  ∀ x y, original.eval₂ hom x = 0 → y ^ 2 = (poly p baseCurve).eval₂ hom x →
    ∃ onCurve : (shortCurve (a : K) (b : K)).Nonsingular x y,
      addOrderOf (WeierstrassCurve.Affine.Point.some x y onCurve) = ell ∧
        SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
            (SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
              (WeierstrassCurve.Affine.Point.some x y onCurve)) +
          p • WeierstrassCurve.Affine.Point.some x y onCurve =
          actual • SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
            (WeierstrassCurve.Affine.Point.some x y onCurve)

structure CertifiedAttempt (p : Nat) [Fact (Nat.Prime p)]
    (original f : Polynomial (ZMod p)) (state : RuntimeComponent (ZMod p)) (actual : Nat) where
  step : RuntimeAttempt f state
  noFailure : step ≠ .failed
  preserved : ∀ children, step = .split children → Preserved original f children
  correct : ∀ residue, step = .result residue → residue = actual

noncomputable def certifyAttempt (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (original : Polynomial (ZMod p)) (baseCurve : List Int) (a b : Int)
    [(shortCurve (a : K) (b : K)).IsElliptic]
    (ell actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < ell) (squarefree : Squarefree original)
    (inverse quotient : Polynomial (ZMod p))
    (cubicUnit : poly p baseCurve * inverse = original * quotient + 1)
    (geometry : Geometry p hom original baseCurve a b ell actual)
    (state : RuntimeComponent (ZMod p)) (valid : Valid original (poly p baseCurve) state) :
    CertifiedAttempt p original (poly p baseCurve) state actual := by
  classical
  let low := initial p state.modulus
  let sign := rawRoot p state
  let reduce := reducer backend p low
  let sourceHost := host backend p low (reduce baseCurve)
  let cache := SchoofIntegerZeroCache.empty p low
    (fun value => sourceHost.model.norm value.constant value.timesY)
  have sourceValid := encoded_valid backend p original (poly p baseCurve) state valid
  match observed : trace backend p low baseCurve sign a ell cache with
  | .returned results =>
    have singleton : results = [actual] := by
      obtain ⟨x, y, compatible⟩ := geometric_nonempty hom original (poly p baseCurve) state valid
      have sourcePoint := (encoded_compatible backend p state valid.monic hom (poly p baseCurve) x y).mpr compatible
      have originalRoot : original.eval₂ hom x = 0 := by
        obtain ⟨factor, equation⟩ := valid.divides
        rw [equation, Polynomial.eval₂_mul, compatible.1, zero_mul]
      obtain ⟨onCurve, order, equation⟩ := geometry x y originalRoot compatible.2.1
      exact trace_success backend p hom low baseCurve sign a b cache x y onCurve
        sourcePoint odd twoNonzero ell actual order actualBound equation results observed
    refine ⟨.result (results.headD 0), ?_, ?_, ?_⟩
    · intro impossible
      cases impossible
    · intro children impossible
      cases impossible
    · intro residue returned
      cases returned
      simp only [singleton, List.headD_cons]
  | .split value failed =>
    have inverseLocal : ∃ childQuotient,
        poly p (reduce baseCurve) * inverse = poly p (low ++ [1]) * childQuotient + 1 := by
      dsimp only [reduce]
      rw [reducer_polynomial, monic_parent_meaning p state.modulus valid.monic]
      exact SchoofSignedRootGuards.reduced_cubic_inverse original state.modulus (poly p baseCurve)
        inverse quotient valid.divides cubicUnit
    let childQuotient := Classical.choose inverseLocal
    have localUnit := Classical.choose_spec inverseLocal
    let chosen := Classical.choice (trace_failure_global backend p hom original low baseCurve sign sourceValid
      squarefree (monic_parent_canonical p state.modulus) a ell cache value failed observed twoNonzero
      inverse childQuotient localUnit)
    let selection := chosen.val
    have preserved := chosen.property
    let children := SchoofSplitCurveTransport.transport _ _ (encoded backend p state)
      (selection.children p low value.constant value.timesY _ _ _
        (monic_parent_canonical p state.modulus) sourceValid.monic)
      (reducer_curve_difference backend p low baseCurve)
    refine ⟨.split (restoreSplit backend p (poly p baseCurve) state valid.monic children), ?_, ?_, ?_⟩
    · intro impossible
      cases impossible
    · intro candidate returned
      cases returned
      exact restoreSplit_preserved backend p original (poly p baseCurve) state valid.monic children preserved
    · intro residue impossible
      cases impossible

noncomputable def attempt (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (original : Polynomial (ZMod p)) (baseCurve : List Int) (a b : Int)
    [(shortCurve (a : K) (b : K)).IsElliptic]
    (ell actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < ell) (squarefree : Squarefree original)
    (inverse quotient : Polynomial (ZMod p))
    (cubicUnit : poly p baseCurve * inverse = original * quotient + 1)
    (geometry : Geometry p hom original baseCurve a b ell actual)
    (state : RuntimeComponent (ZMod p)) : RuntimeAttempt (poly p baseCurve) state := by
  classical
  exact if valid : Valid original (poly p baseCurve) state then
    (certifyAttempt backend p hom original baseCurve a b ell actual odd twoNonzero
      actualBound squarefree inverse quotient cubicUnit geometry state valid).step
    else .failed

/-- All callbacks of the retry theorem are discharged by the source
attempt above. Its mathematical inputs remain visible in the statement. -/
theorem retry_correct_with_budget (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (original : Polynomial (ZMod p)) (baseCurve : List Int) (a b : Int)
    [(shortCurve (a : K) (b : K)).IsElliptic]
    (ell actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < ell) (squarefree : Squarefree original)
    (inverse quotient : Polynomial (ZMod p))
    (cubicUnit : poly p baseCurve * inverse = original * quotient + 1)
    (geometry : Geometry p hom original baseCurve a b ell actual)
    (state : RuntimeComponent (ZMod p)) (valid : Valid original (poly p baseCurve) state) :
    let run := attempt backend p hom original baseCurve a b ell actual odd twoNonzero
      actualBound squarefree inverse quotient cubicUnit geometry
    retryTrace (poly p baseCurve) run state = some actual ∧
      attempts (poly p baseCurve) run state ≤ 2 * weight state - 1 := by
  classical
  apply SchoofSourceSplitInvariant.retryTrace_correct_with_budget hom original (poly p baseCurve)
    (attempt backend p hom original baseCurve a b ell actual odd twoNonzero
      actualBound squarefree inverse quotient cubicUnit geometry) actual _ _ _ state valid
  · intro parent children parentValid requested
    simp only [attempt, dite_eq_left parentValid] at requested
    exact (certifyAttempt backend p hom original baseCurve a b ell actual odd twoNonzero
      actualBound squarefree inverse quotient cubicUnit geometry parent parentValid).preserved children requested
  · intro parent parentValid
    simp only [attempt, dite_eq_left parentValid]
    exact (certifyAttempt backend p hom original baseCurve a b ell actual odd twoNonzero
      actualBound squarefree inverse quotient cubicUnit geometry parent parentValid).noFailure
  · intro parent residue parentValid returned _ _ _
    simp only [attempt, dite_eq_left parentValid] at returned
    exact (certifyAttempt backend p hom original baseCurve a b ell actual odd twoNonzero
      actualBound squarefree inverse quotient cubicUnit geometry parent parentValid).correct residue returned

theorem initial_retry_correct_with_budget (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (original : Polynomial (ZMod p)) (baseCurve : List Int) (a b : Int)
    [(shortCurve (a : K) (b : K)).IsElliptic]
    (ell actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < ell) (squarefree : Squarefree original)
    (inverse quotient : Polynomial (ZMod p))
    (cubicUnit : poly p baseCurve * inverse = original * quotient + 1)
    (geometry : Geometry p hom original baseCurve a b ell actual)
    (monic : original.Monic) (positive : 0 < original.natDegree) :
    let run := attempt backend p hom original baseCurve a b ell actual odd twoNonzero
      actualBound squarefree inverse quotient cubicUnit geometry
    retryTrace (poly p baseCurve) run ⟨original, none⟩ = some actual ∧
      attempts (poly p baseCurve) run ⟨original, none⟩ ≤ 4 * original.natDegree - 1 := by
  have result := retry_correct_with_budget backend p hom original baseCurve a b ell actual odd twoNonzero
    actualBound squarefree inverse quotient cubicUnit geometry ⟨original, none⟩
    (initial_valid original (poly p baseCurve) monic positive)
  have weightEq : 2 * weight (⟨original, none⟩ : RuntimeComponent (ZMod p)) =
      4 * original.natDegree := by
    simp only [weight, Option.isNone_none, ↓reduceIte]
    omega
  simpa only [weightEq] using result

end Cryptopals.SchoofSourceRetry
