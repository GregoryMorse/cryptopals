import SchoofQueryBudget
import SchoofStatefulUnitCache
import SchoofSourceRetry
import SchoofOddSourceRetry
import SchoofOddDegree

/-! Reached zero tests over the complete factor/sign retry tree, using the
actual prepared arrays and the updating positive-unit cache. This accounts
for aborted parent scans as well as both children. Polynomial preparation,
gcd/inverse work and coefficient bit costs remain separate obligations. -/
namespace Cryptopals.SchoofRetryQueryBudget

open Polynomial
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofIntegerZeroTest
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofSplitComplexity
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofPreparedHost
open Cryptopals.SchoofSourceArrayEncoding
open Cryptopals.SchoofSourceComponentEncoding
open Cryptopals.SchoofFrobeniusPreparation
open Cryptopals.SchoofTraceQueries
open Cryptopals.SchoofQueryBudget

noncomputable def attemptQueries (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (baseCurve : List Int) (a : Int) (ell : Nat) (state : RuntimeComponent (ZMod p)) : Nat :=
  let low := initial p state.modulus
  let reduce := reducer backend p low
  let f := reduce baseCurve
  let norm := fun value : Coordinate => (host backend p low f).model.norm value.constant value.timesY
  let inputs := prepare p p reduce baseCurve (rawRoot p state)
  visits (SchoofStatefulUnitCache.query p low norm)
    (traceProgram (SchoofStatefulUnitCache.uncachedOps p low f reduce norm)
      (curveA reduce a) p ell inputs.point inputs.image inputs.second)
    (SchoofIntegerZeroCache.empty p low norm)

theorem attemptQueries_le (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (baseCurve : List Int) (a : Int) (ell : Nat) (state : RuntimeComponent (ZMod p))
    (positive : 0 < ell) :
    attemptQueries backend p baseCurve a ell state ≤ 8 * Nat.size (p % ell) + 10 * ell := by
  unfold attemptQueries
  exact trace_visits _ _ _ _ _ _ _ _ positive _

variable {F : Type*} [Field F]

noncomputable def treeQueries (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F, RuntimeAttempt f component)
    (cost : RuntimeComponent F → Nat) (component : RuntimeComponent F) : Nat :=
  match attempt component with
  | .failed => cost component
  | .result _ => cost component
  | .split children => cost component + treeQueries f attempt cost children.left +
      treeQueries f attempt cost children.right
termination_by component.rank
decreasing_by
  · exact children.leftSmaller
  · exact children.rightSmaller

theorem treeQueries_le_attempts (f : Polynomial F)
    (attempt : ∀ component : RuntimeComponent F, RuntimeAttempt f component)
    (cost : RuntimeComponent F → Nat) (limit : Nat) (bounded : ∀ component, cost component ≤ limit)
    (component : RuntimeComponent F) :
    treeQueries f attempt cost component ≤ attempts f attempt component * limit := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
    cases observed : attempt component with
    | failed =>
      rw [treeQueries, attempts, observed]
      simpa only [Nat.one_mul] using bounded component
    | result residue =>
      rw [treeQueries, attempts, observed]
      simpa only [Nat.one_mul] using bounded component
    | split children =>
      have left := ih children.left children.leftSmaller
      have right := ih children.right children.rightSmaller
      have here := bounded component
      rw [treeQueries, attempts, observed]
      dsimp only
      calc
        cost component + treeQueries f attempt cost children.left +
            treeQueries f attempt cost children.right ≤
          limit + attempts f attempt children.left * limit + attempts f attempt children.right * limit :=
            Nat.add_le_add (Nat.add_le_add here left) right
        _ = (1 + attempts f attempt children.left + attempts f attempt children.right) * limit := by ring

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

/-- Classical division polynomials need not be monic. The host starts
with their monic normalization, which retains degree and divides the
original polynomial used by the geometric theorem. -/
theorem normalized_initial_valid [DecidableEq F] (original f : Polynomial F)
    (positive : 0 < original.natDegree) :
    Valid original f ⟨normalize original, none⟩ := by
  classical
  have nonzero : original ≠ 0 := by
    intro zero
    simp only [zero, Polynomial.natDegree_zero, lt_self_iff_false] at positive
  refine ⟨Polynomial.monic_normalize nonzero, ?_, ?_, ?_⟩
  · simpa only [Polynomial.natDegree_normalize] using positive
  · exact normalize_dvd_iff.mpr dvd_rfl
  · intro root impossible
    cases impossible

/-- Geometry remains explicit, but neither the query budget nor source
split preservation is assumed. Both aborting and successful attempts are
charged, with a freshly empty component-local cache at each restart. -/
theorem initial_source_retry_with_query_budget (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [CharP K p] (hom : ZMod p →+* K)
    (original : Polynomial (ZMod p)) (baseCurve : List Int) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (ell actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < ell) (squarefree : Squarefree original)
    (inverse quotient : Polynomial (ZMod p))
    (cubicUnit : poly p baseCurve * inverse = original * quotient + 1)
    (geometry : SchoofSourceRetry.Geometry p hom original baseCurve a b ell actual)
    (monic : original.Monic) (positive : 0 < original.natDegree) :
    let run := SchoofSourceRetry.attempt backend p hom original baseCurve a b ell actual odd twoNonzero
      actualBound squarefree inverse quotient cubicUnit geometry
    retryTrace (poly p baseCurve) run ⟨original, none⟩ = some actual ∧
      treeQueries (poly p baseCurve) run (attemptQueries backend p baseCurve a ell) ⟨original, none⟩ ≤
        (4 * original.natDegree - 1) * (8 * Nat.size (p % ell) + 10 * ell) := by
  let run := SchoofSourceRetry.attempt backend p hom original baseCurve a b ell actual odd twoNonzero
    actualBound squarefree inverse quotient cubicUnit geometry
  have result := SchoofSourceRetry.initial_retry_correct_with_budget backend p hom original baseCurve
    a b ell actual odd twoNonzero actualBound squarefree inverse quotient cubicUnit geometry monic positive
  refine ⟨result.1, ?_⟩
  have bound := treeQueries_le_attempts (poly p baseCurve) run (attemptQueries backend p baseCurve a ell)
    (8 * Nat.size (p % ell) + 10 * ell)
    (fun state => attemptQueries_le backend p baseCurve a ell state (by omega)) ⟨original, none⟩
  exact bound.trans (Nat.mul_le_mul_right _ result.2)

theorem normalized_source_retry_with_query_budget (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [CharP K p] (hom : ZMod p →+* K)
    (original : Polynomial (ZMod p)) (baseCurve : List Int) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (ell actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < ell) (squarefree : Squarefree original)
    (inverse quotient : Polynomial (ZMod p))
    (cubicUnit : poly p baseCurve * inverse = original * quotient + 1)
    (geometry : SchoofSourceRetry.Geometry p hom original baseCurve a b ell actual)
    (positive : 0 < original.natDegree) :
    let run := SchoofSourceRetry.attempt backend p hom original baseCurve a b ell actual odd twoNonzero
      actualBound squarefree inverse quotient cubicUnit geometry
    retryTrace (poly p baseCurve) run ⟨normalize original, none⟩ = some actual ∧
      treeQueries (poly p baseCurve) run (attemptQueries backend p baseCurve a ell)
        ⟨normalize original, none⟩ ≤
          (4 * original.natDegree - 1) * (8 * Nat.size (p % ell) + 10 * ell) := by
  classical
  let run := SchoofSourceRetry.attempt backend p hom original baseCurve a b ell actual odd twoNonzero
    actualBound squarefree inverse quotient cubicUnit geometry
  have result := SchoofSourceRetry.retry_correct_with_budget backend p hom original baseCurve a b ell
    actual odd twoNonzero actualBound squarefree inverse quotient cubicUnit geometry
    ⟨normalize original, none⟩ (normalized_initial_valid original (poly p baseCurve) positive)
  have weightEq : 2 * weight (⟨normalize original, none⟩ : RuntimeComponent (ZMod p)) =
      4 * original.natDegree := by
    simp only [weight, Option.isNone_none, ↓reduceIte, Polynomial.natDegree_normalize]
    omega
  have attemptsBound : attempts (poly p baseCurve) run ⟨normalize original, none⟩ ≤
      4 * original.natDegree - 1 := by
    simpa only [weightEq] using result.2
  refine ⟨result.1, ?_⟩
  have bound := treeQueries_le_attempts (poly p baseCurve) run (attemptQueries backend p baseCurve a ell)
    (8 * Nat.size (p % ell) + 10 * ell)
    (fun state => attemptQueries_le backend p baseCurve a ell state (by omega)) ⟨normalize original, none⟩
  exact bound.trans (Nat.mul_le_mul_right _ attemptsBound)

/-- The actual odd-division initial component, with its required monic
normalization and a cubic-unit certificate derived from smoothness. -/
theorem normalized_odd_retry_with_query_budget (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (m actual : Nat) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < 2 * m + 1)
    (squarefree : Squarefree (SchoofOddSourceRetry.original p a b m))
    (geometry : SchoofSourceRetry.Geometry p (algebraMap (ZMod p) K)
      (SchoofOddSourceRetry.original p a b m) (SchoofOddSourceRetry.baseCurve a b)
      a b (2 * m + 1) actual)
    (positive : 0 < m) (primeToField : ((2 * m + 1 : Nat) : ZMod p) ≠ 0) :
    let run := SchoofOddSourceRetry.oddAttempt backend p a b m actual odd twoNonzero
      actualBound squarefree geometry
    let original := SchoofOddSourceRetry.original p a b m
    let curve := SchoofOddSourceRetry.baseCurve a b
    retryTrace (poly p curve) run ⟨normalize original, none⟩ = some actual ∧
      treeQueries (poly p curve) run (attemptQueries backend p curve a (2 * m + 1))
        ⟨normalize original, none⟩ ≤
          (4 * original.natDegree - 1) * (8 * Nat.size (p % (2 * m + 1)) + 10 * (2 * m + 1)) := by
  unfold SchoofOddSourceRetry.oddAttempt
  have degree : (SchoofOddSourceRetry.original p a b m).natDegree = ((2 * m + 1) ^ 2 - 1) / 2 :=
    SchoofOddDegree.odd_classical_degree p a b (2 * m + 1) ⟨m, rfl⟩ primeToField
  have polynomialPositive : 0 < (SchoofOddSourceRetry.original p a b m).natDegree := by
    rw [degree]
    have square : 9 ≤ (2 * m + 1) ^ 2 := by nlinarith
    omega
  exact normalized_source_retry_with_query_budget backend p (algebraMap (ZMod p) K)
    (SchoofOddSourceRetry.original p a b m) (SchoofOddSourceRetry.baseCurve a b) a b (2 * m + 1)
    actual odd twoNonzero actualBound squarefree _ _ _ geometry polynomialPositive

end Cryptopals.SchoofRetryQueryBudget
