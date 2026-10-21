import SchoofSourceGeometry
import SchoofRawAttempt
import SchoofPsi17FullScan
import SchoofPsi17PublishedRootLaw

/-! Instantiate the composed source-retry theorem at seventeen. The
torsion order, trace equation, squarefreeness and cubic-unit premise are
proved from the published curve and its classical division polynomial.
No successful-scan or valid-split callback is assumed. -/
namespace Cryptopals.SchoofPsi17SourceRetry

open Polynomial
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofSplitComplexity
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofPreparedHost
open Cryptopals.SchoofSourceRetry
open Cryptopals.QuadraticTwistCount

abbrev field : Nat := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  SchoofTorsionRing.shortCurve (-95051 : ZMod field) (11279326 : ZMod field)
noncomputable abbrev original : Polynomial (ZMod field) := W.preΨ (17 : Int)
def baseCurve : List Int := [11279326, -95051, 0, 1]

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa only [field] using PrattField.published_field_prime_literal⟩

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
  [Algebra (ZMod field) K] [CharP K field]
  [(shortCurve ((-95051 : Int) : K) ((11279326 : Int) : K)).IsElliptic]

theorem published_geometry : Geometry field (algebraMap (ZMod field) K)
    original baseCurve (-95051) 11279326 17 13 := by
  apply SchoofSourceGeometry.geometry_of_root_law field (algebraMap (ZMod field) K)
    (-95051) 11279326 original 17 13 (by decide)
  · intro x y onCurve root
    let hom := algebraMap (ZMod field) K
    have ha : hom (-95051 : ZMod field) = ((-95051 : Int) : K) := map_intCast hom (-95051)
    have hb : hom (11279326 : ZMod field) = ((11279326 : Int) : K) := map_intCast hom 11279326
    haveI : (shortCurve (hom (-95051 : ZMod field)) (hom (11279326 : ZMod field))).IsElliptic := by
      rw [ha, hb]
      infer_instance
    have onMapped : (shortCurve (hom (-95051 : ZMod field)) (hom (11279326 : ZMod field))).Nonsingular x y := by
      simpa only [ha, hb] using onCurve
    have killedMapped := SchoofPsi17PublishedRootLaw.published_psi17_root_implies_seventeen_torsion
      x y onMapped root
    exact SchoofSourceGeometry.transport_killed (by rw [ha, hb]) 17 x y onMapped onCurve killedMapped
  · intro point killed
    simpa only [show field % 17 = 10 by decide] using
      SchoofPsi17FullScan.group_scan_on_seventeen_torsion point killed

include K in
theorem published_cubic_unit : ∃ inverse quotient : Polynomial (ZMod field),
    poly field baseCurve * inverse = original * quotient + 1 := by
  simpa only [baseCurve, original, W, SchoofOddSourceRetry.baseCurve,
    SchoofOddSourceRetry.original, Nat.reduceMul, Nat.reduceAdd, Nat.cast_ofNat] using
    SchoofOddSourceRetry.cubic_unit field (K := K) (-95051) 11279326 8

noncomputable def publishedAttempt (backend : Backend) (state : RuntimeComponent (ZMod field)) :
    RuntimeAttempt (poly field baseCurve) state :=
  SchoofRawAttempt.oddAttempt backend field (-95051) 11279326 8
    SchoofPsi5Published.published_two_nonzero SchoofPsi17Count.published_psi17_squarefree state

private theorem published_attempt_refines (backend : Backend) :
    publishedAttempt (K := K) backend = SchoofOddSourceRetry.oddAttempt backend field
      (-95051) 11279326 8 13 (by decide) SchoofPsi5Published.published_two_nonzero (by decide)
      SchoofPsi17Count.published_psi17_squarefree published_geometry := by
  funext state
  exact SchoofRawAttempt.odd_attempt_refines backend field (-95051) 11279326 8 13
    (by decide) SchoofPsi5Published.published_two_nonzero (by decide)
    SchoofPsi17Count.published_psi17_squarefree published_geometry state

theorem published_retry_correct_with_budget (backend : Backend) (state : RuntimeComponent (ZMod field))
    (valid : Valid original (poly field baseCurve) state) :
    retryTrace (poly field baseCurve) (publishedAttempt (K := K) backend) state = some 13 ∧
      attempts (poly field baseCurve) (publishedAttempt (K := K) backend) state ≤ 2 * weight state - 1 := by
  rw [published_attempt_refines]
  exact SchoofOddSourceRetry.odd_retry_correct_with_budget backend field
    (-95051) 11279326 8 13 (by decide) SchoofPsi5Published.published_two_nonzero (by decide)
    SchoofPsi17Count.published_psi17_squarefree published_geometry state valid

private theorem published_degree : original.natDegree = 144 := by
  simpa only [original, W, show (17 ^ 2 - 1) / 2 = (144 : Nat) by decide] using
    SchoofOddDegree.odd_classical_degree field (-95051) 11279326 17 (by decide) (by decide)

/-- Recovery from the actual monic initial quotient, for both source
backends. The bound counts reached zero tests throughout the retry tree. -/
theorem published_initial_retry_and_query_budget (backend : Backend) :
    retryTrace (poly field baseCurve) (publishedAttempt (K := K) backend)
        ⟨normalize original, none⟩ = some 13 ∧
      SchoofRetryQueryBudget.treeQueries (poly field baseCurve) (publishedAttempt (K := K) backend)
        (SchoofRetryQueryBudget.attemptQueries backend field baseCurve (-95051) 17)
        ⟨normalize original, none⟩ ≤ 116150 := by
  have result := SchoofRetryQueryBudget.normalized_odd_retry_with_query_budget backend field
    (-95051) 11279326 8 13 (by decide) SchoofPsi5Published.published_two_nonzero (by decide)
    SchoofPsi17Count.published_psi17_squarefree published_geometry (by decide) (by decide)
  dsimp only at result
  rw [← published_attempt_refines] at result
  change retryTrace (poly field baseCurve) (publishedAttempt (K := K) backend)
      ⟨normalize original, none⟩ = some 13 ∧
    SchoofRetryQueryBudget.treeQueries (poly field baseCurve) (publishedAttempt (K := K) backend)
      (SchoofRetryQueryBudget.attemptQueries backend field baseCurve (-95051) 17)
      ⟨normalize original, none⟩ ≤
        (4 * original.natDegree - 1) * (8 * Nat.size (field % 17) + 10 * 17) at result
  have budget : (4 * (144 : Nat) - 1) * (8 * Nat.size (field % 17) + 10 * 17) = 116150 := by decide
  simpa only [published_degree, budget] using result

/-- Start with the computed manual division polynomial and its checked
monic constructor, then recover the residue and charge the same run. -/
theorem published_generated_retry_and_budgets (backend : Backend) :
    ∃ restarts tests,
      SchoofGeneratedRetry.execute backend field (-95051) 11279326 17 (publishedAttempt (K := K) backend) =
        some (13, restarts, tests) ∧ restarts ≤ 575 ∧ tests ≤ 116150 := by
  have result := SchoofRawAttempt.generated_odd_retry_with_budgets backend field
    (-95051) 11279326 8 13 (by decide) (by decide)
    SchoofPsi5Published.published_two_nonzero (by decide)
    SchoofPsi17Count.published_psi17_squarefree published_geometry (by decide) (by decide)
  change ∃ restarts tests,
    SchoofGeneratedRetry.execute backend field (-95051) 11279326 17 (publishedAttempt (K := K) backend) =
      some (13, restarts, tests) ∧ restarts ≤ 4 * ((17 ^ 2 - 1) / 2) - 1 ∧
        tests ≤ (4 * ((17 ^ 2 - 1) / 2) - 1) * (8 * Nat.size (field % 17) + 10 * 17) at result
  have attemptsBound : 4 * ((17 ^ 2 - 1) / 2) - 1 = (575 : Nat) := by decide
  have testsBound : (4 * ((17 ^ 2 - 1) / 2) - 1) * (8 * Nat.size (field % 17) + 10 * 17) = 116150 := by decide
  simpa only [attemptsBound, testsBound] using result

end Cryptopals.SchoofPsi17SourceRetry
