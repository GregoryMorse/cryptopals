import SchoofGeneratedRetry

/-! The source attempt as a data program, with no trace/order answer or
torsion/Frobenius geometry argument. Mathematical geometry is needed only
by the correctness theorem. Failure selection retains the same checked
gcd/sign constructors and positive-degree component invariant. -/
namespace Cryptopals.SchoofRawAttempt

open Polynomial
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofSplitComplexity
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofPreparedHost
open Cryptopals.SchoofSourceArrayEncoding
open Cryptopals.SchoofSourceComponentEncoding

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

noncomputable def validAttempt (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (original : Polynomial (ZMod p)) (baseCurve : List Int)
    (a : Int) (ell : Nat) (twoNonzero : (2 : K) ≠ 0) (squarefree : Squarefree original)
    (inverse quotient : Polynomial (ZMod p))
    (cubicUnit : poly p baseCurve * inverse = original * quotient + 1)
    (state : RuntimeComponent (ZMod p)) (valid : Valid original (poly p baseCurve) state) :
    RuntimeAttempt (poly p baseCurve) state := by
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
    match results with
    | [scalar] => exact .result scalar
    | _ => exact .failed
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
    let children := SchoofSplitCurveTransport.transport _ _ (encoded backend p state)
      (selection.children p low value.constant value.timesY _ _ _
        (monic_parent_canonical p state.modulus) sourceValid.monic)
      (reducer_curve_difference backend p low baseCurve)
    exact .split (restoreSplit backend p (poly p baseCurve) state valid.monic children)

noncomputable def attempt (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (original : Polynomial (ZMod p)) (baseCurve : List Int)
    (a : Int) (ell : Nat) (twoNonzero : (2 : K) ≠ 0) (squarefree : Squarefree original)
    (inverse quotient : Polynomial (ZMod p))
    (cubicUnit : poly p baseCurve * inverse = original * quotient + 1)
    (state : RuntimeComponent (ZMod p)) : RuntimeAttempt (poly p baseCurve) state := by
  classical
  exact if valid : Valid original (poly p baseCurve) state then
    validAttempt backend p hom original baseCurve a ell twoNonzero squarefree inverse quotient cubicUnit state valid
    else .failed

theorem valid_attempt_refines (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (original : Polynomial (ZMod p)) (baseCurve : List Int) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (ell actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < ell) (squarefree : Squarefree original)
    (inverse quotient : Polynomial (ZMod p))
    (cubicUnit : poly p baseCurve * inverse = original * quotient + 1)
    (geometry : SchoofSourceRetry.Geometry p hom original baseCurve a b ell actual)
    (state : RuntimeComponent (ZMod p)) (valid : Valid original (poly p baseCurve) state) :
    validAttempt backend p hom original baseCurve a ell twoNonzero squarefree inverse quotient cubicUnit state valid =
      (SchoofSourceRetry.certifyAttempt backend p hom original baseCurve a b ell actual odd twoNonzero
        actualBound squarefree inverse quotient cubicUnit geometry state valid).step := by
  let low := initial p state.modulus
  let sign := rawRoot p state
  let reduce := reducer backend p low
  let sourceHost := host backend p low (reduce baseCurve)
  let cache := SchoofIntegerZeroCache.empty p low
    (fun value => sourceHost.model.norm value.constant value.timesY)
  have singleton (results : List Nat)
      (observed : trace backend p low baseCurve sign a ell cache = .returned results) :
      results = [actual] := by
    obtain ⟨x, y, compatible⟩ := geometric_nonempty hom original (poly p baseCurve) state valid
    have sourcePoint :=
      (encoded_compatible backend p state valid.monic hom (poly p baseCurve) x y).mpr compatible
    have originalRoot : original.eval₂ hom x = 0 := by
      obtain ⟨factor, equation⟩ := valid.divides
      rw [equation, Polynomial.eval₂_mul, compatible.1, zero_mul]
    obtain ⟨onCurve, order, equation⟩ := geometry x y originalRoot compatible.2.1
    exact trace_success backend p hom low baseCurve sign a b cache x y onCurve
      sourcePoint odd twoNonzero ell actual order actualBound equation results observed
  unfold validAttempt SchoofSourceRetry.certifyAttempt
  dsimp only
  split
  · rename_i results observed
    have unique := singleton results observed
    subst results
    simp only
    split
    · rename_i other otherObserved
      have same := SchoofIntegerExceptions.Outcome.returned.inj (observed.symm.trans otherObserved)
      cases same
      rfl
    · rename_i value failed otherObserved
      cases observed.symm.trans otherObserved
  · rename_i value failed observed
    split
    · rename_i results otherObserved
      cases observed.symm.trans otherObserved
    · rename_i other otherFailed otherObserved
      have equal := observed.symm.trans otherObserved
      injection equal with same
      cases same
      rfl

theorem attempt_refines (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (original : Polynomial (ZMod p)) (baseCurve : List Int) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (ell actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < ell) (squarefree : Squarefree original)
    (inverse quotient : Polynomial (ZMod p))
    (cubicUnit : poly p baseCurve * inverse = original * quotient + 1)
    (geometry : SchoofSourceRetry.Geometry p hom original baseCurve a b ell actual)
    (state : RuntimeComponent (ZMod p)) :
    attempt backend p hom original baseCurve a ell twoNonzero squarefree inverse quotient cubicUnit state =
      SchoofSourceRetry.attempt backend p hom original baseCurve a b ell actual odd twoNonzero
        actualBound squarefree inverse quotient cubicUnit geometry state := by
  unfold attempt SchoofSourceRetry.attempt
  split
  · exact valid_attempt_refines backend p hom original baseCurve a b ell actual odd twoNonzero
      actualBound squarefree inverse quotient cubicUnit geometry state _
  · rfl

theorem retry_correct_with_budget (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (original : Polynomial (ZMod p)) (baseCurve : List Int) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (ell actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < ell) (squarefree : Squarefree original)
    (inverse quotient : Polynomial (ZMod p))
    (cubicUnit : poly p baseCurve * inverse = original * quotient + 1)
    (geometry : SchoofSourceRetry.Geometry p hom original baseCurve a b ell actual)
    (state : RuntimeComponent (ZMod p)) (valid : Valid original (poly p baseCurve) state) :
    let run := attempt backend p hom original baseCurve a ell twoNonzero squarefree inverse quotient cubicUnit
    retryTrace (poly p baseCurve) run state = some actual ∧
      attempts (poly p baseCurve) run state ≤ 2 * weight state - 1 := by
  have same : attempt backend p hom original baseCurve a ell twoNonzero squarefree inverse quotient cubicUnit =
      SchoofSourceRetry.attempt backend p hom original baseCurve a b ell actual odd twoNonzero
        actualBound squarefree inverse quotient cubicUnit geometry := by
    funext component
    exact attempt_refines backend p hom original baseCurve a b ell actual odd twoNonzero actualBound
      squarefree inverse quotient cubicUnit geometry component
  dsimp only
  rw [same]
  exact SchoofSourceRetry.retry_correct_with_budget backend p hom original baseCurve a b ell actual odd twoNonzero
    actualBound squarefree inverse quotient cubicUnit geometry state valid

/-- The odd-index program derives its cubic certificate from smoothness.
Its data interface contains only the curve, index and source backend. -/
noncomputable def oddAttempt (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (m : Nat) (twoNonzero : (2 : K) ≠ 0)
    (squarefree : Squarefree (SchoofOddSourceRetry.original p a b m))
    (state : RuntimeComponent (ZMod p)) : RuntimeAttempt (poly p (SchoofOddSourceRetry.baseCurve a b)) state :=
  let inverse := Classical.choose (SchoofOddSourceRetry.cubic_unit p (K := K) a b m)
  let found := Classical.choose_spec (SchoofOddSourceRetry.cubic_unit p (K := K) a b m)
  let quotient := Classical.choose found
  let certificate := Classical.choose_spec found
  attempt backend p (algebraMap (ZMod p) K) (SchoofOddSourceRetry.original p a b m)
    (SchoofOddSourceRetry.baseCurve a b) a (2 * m + 1) twoNonzero squarefree
    inverse quotient certificate state

theorem odd_attempt_refines (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (m actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < 2 * m + 1)
    (squarefree : Squarefree (SchoofOddSourceRetry.original p a b m))
    (geometry : SchoofSourceRetry.Geometry p (algebraMap (ZMod p) K)
      (SchoofOddSourceRetry.original p a b m) (SchoofOddSourceRetry.baseCurve a b) a b (2 * m + 1) actual)
    (state : RuntimeComponent (ZMod p)) :
    oddAttempt backend p a b m twoNonzero squarefree state =
      SchoofOddSourceRetry.oddAttempt backend p a b m actual odd twoNonzero actualBound squarefree geometry state := by
  unfold oddAttempt SchoofOddSourceRetry.oddAttempt
  apply attempt_refines

/-- Generated coefficients, normalization, scan and retry use no proposed
trace or order as input. Geometry occurs only in this correctness theorem. -/
theorem generated_odd_retry_with_budgets (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (m actual : Nat) (largeField : 3 < p) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < 2 * m + 1)
    (squarefree : Squarefree (SchoofOddSourceRetry.original p a b m))
    (geometry : SchoofSourceRetry.Geometry p (algebraMap (ZMod p) K)
      (SchoofOddSourceRetry.original p a b m) (SchoofOddSourceRetry.baseCurve a b) a b (2 * m + 1) actual)
    (positive : 0 < m) (primeToField : ((2 * m + 1 : Nat) : ZMod p) ≠ 0) :
    let run := oddAttempt backend p a b m twoNonzero squarefree
    let degree := ((2 * m + 1) ^ 2 - 1) / 2
    ∃ restarts tests,
      SchoofGeneratedRetry.execute backend p a b (2 * m + 1) run = some (actual, restarts, tests) ∧
        restarts ≤ 4 * degree - 1 ∧
          tests ≤ (4 * degree - 1) * (8 * Nat.size (p % (2 * m + 1)) + 10 * (2 * m + 1)) := by
  have same : oddAttempt backend p a b m twoNonzero squarefree =
      SchoofOddSourceRetry.oddAttempt backend p a b m actual odd twoNonzero actualBound squarefree geometry := by
    funext component
    exact odd_attempt_refines backend p a b m actual odd twoNonzero actualBound squarefree geometry component
  dsimp only
  rw [same]
  exact SchoofGeneratedRetry.generated_odd_retry_with_budgets backend p a b m actual largeField odd twoNonzero
    actualBound squarefree geometry positive primeToField

end Cryptopals.SchoofRawAttempt
