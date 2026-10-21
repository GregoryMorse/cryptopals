import SchoofSourceRetry
import SchoofOddVertical

/-! Uniform source-retry specialization for odd division polynomials.
The cubic inverse is derived from smooth-curve geometry, for every odd
index; callers no longer supply a separate numerical inverse certificate.
Torsion/Frobenius geometry and squarefreeness remain explicit obligations. -/
namespace Cryptopals.SchoofOddSourceRetry

open Polynomial
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofSplitComplexity
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofPreparedHost
open Cryptopals.SchoofSourceRetry
open Cryptopals.QuadraticTwistCount (shortCurve)

def baseCurve (a b : Int) : List Int := [b, a, 0, 1]

noncomputable def original (p : Nat) (a b : Int) (m : Nat) : Polynomial (ZMod p) :=
  (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ ((2 * m + 1 : Nat) : Int)

theorem cubic_unit (p : Nat) [Fact (Nat.Prime p)] {K : Type*} [Field K] [DecidableEq K]
    [IsAlgClosed K] [Algebra (ZMod p) K] (a b : Int)
    [(shortCurve (a : K) (b : K)).IsElliptic] (m : Nat) :
    ∃ inverse quotient : Polynomial (ZMod p),
      poly p (baseCurve a b) * inverse = original p a b m * quotient + 1 := by
  let hom := algebraMap (ZMod p) K
  have ha : hom (a : ZMod p) = (a : K) := map_intCast hom a
  have hb : hom (b : ZMod p) = (b : K) := map_intCast hom b
  haveI : (shortCurve (hom (a : ZMod p)) (hom (b : ZMod p))).IsElliptic := by
    rw [ha, hb]
    infer_instance
  obtain ⟨inverse, quotient, equation⟩ :=
    SchoofOddVertical.odd_cubic_bezout (K := K) (a : ZMod p) (b : ZMod p) m
  refine ⟨inverse, quotient, ?_⟩
  have meaning : poly p (baseCurve a b) = SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p) :=
    SchoofOddVertical.integer_cubic p a b
  rw [meaning]
  exact equation

noncomputable def oddAttempt (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : K) (b : K)).IsElliptic]
    (m actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < 2 * m + 1) (squarefree : Squarefree (original p a b m))
    (geometry : Geometry p (algebraMap (ZMod p) K) (original p a b m) (baseCurve a b)
      a b (2 * m + 1) actual) (state : RuntimeComponent (ZMod p)) :
    RuntimeAttempt (poly p (baseCurve a b)) state :=
  let inverse := Classical.choose (cubic_unit p (K := K) a b m)
  let found := Classical.choose_spec (cubic_unit p (K := K) a b m)
  let quotient := Classical.choose found
  let certificate := Classical.choose_spec found
  attempt backend p (algebraMap (ZMod p) K) (original p a b m) (baseCurve a b) a b (2 * m + 1) actual
    odd twoNonzero actualBound squarefree inverse quotient certificate geometry state

theorem odd_retry_correct_with_budget (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : K) (b : K)).IsElliptic]
    (m actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < 2 * m + 1) (squarefree : Squarefree (original p a b m))
    (geometry : Geometry p (algebraMap (ZMod p) K) (original p a b m) (baseCurve a b)
      a b (2 * m + 1) actual) (state : RuntimeComponent (ZMod p))
    (valid : Valid (original p a b m) (poly p (baseCurve a b)) state) :
    retryTrace (poly p (baseCurve a b))
        (oddAttempt backend p a b m actual odd twoNonzero actualBound squarefree geometry) state = some actual ∧
      attempts (poly p (baseCurve a b))
        (oddAttempt backend p a b m actual odd twoNonzero actualBound squarefree geometry) state ≤
          2 * weight state - 1 := by
  unfold oddAttempt
  exact retry_correct_with_budget backend p (algebraMap (ZMod p) K) (original p a b m)
    (baseCurve a b) a b (2 * m + 1) actual odd twoNonzero actualBound squarefree _ _ _ geometry state valid

end Cryptopals.SchoofOddSourceRetry
