import SchoofModulusSource

/-! Start the source retry controller with coefficients actually computed
by the manual division-free evaluator and monic constructor. Neither an
input modulus, successful source scan, nor a source-correctness callback
is supplied. Torsion/Frobenius geometry and squarefreeness remain explicit
mathematical premises. Counts below are reached tests and component
attempts, not a bit-complexity claim. -/
namespace Cryptopals.SchoofGeneratedRetry

open Polynomial
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofSplitComplexity
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofPreparedHost
open Cryptopals.SchoofSourceArrayEncoding
open Cryptopals.SchoofOddSourceRetry
open Cryptopals.SchoofRetryQueryBudget

noncomputable def initialComponent (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) :
    Option (RuntimeComponent (ZMod p)) :=
  (SchoofModulusSource.divisionModulusFree p a b ell).map fun values => ⟨poly p values, none⟩

theorem initial_component_correct (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (largeField : 3 < p) (largeIndex : 2 < ell) (odd : ell % 2 = 1)
    (primeToField : (ell : ZMod p) ≠ 0) :
    let original := (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)
    initialComponent p a b ell = some ⟨normalize original, none⟩ := by
  have nonzero : (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int) ≠ 0 :=
    (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ_ne_zero
      (by exact_mod_cast primeToField)
  rw [initialComponent, ← SchoofModulusSource.division_modulus_eq_free p largeField a b ell,
    SchoofModulusSource.division_modulus_correct p a b ell largeField largeIndex odd primeToField]
  simp only [Option.map_some, monic_parent_meaning p _ (Polynomial.monic_normalize nonzero)]

theorem initial_component_valid (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (largeField : 3 < p) (largeIndex : 2 < ell) (odd : ell % 2 = 1)
    (primeToField : (ell : ZMod p) ≠ 0) (state : RuntimeComponent (ZMod p))
    (returned : initialComponent p a b ell = some state) :
    let original := (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)
    Valid original (poly p (baseCurve a b)) state := by
  have correct := initial_component_correct p a b ell largeField largeIndex odd primeToField
  have same := Option.some.inj (returned.symm.trans correct)
  rw [same]
  apply normalized_initial_valid
  rw [SchoofOddDegree.odd_classical_degree p a b ell (Nat.odd_iff.mpr odd) primeToField]
  have square : 9 ≤ ell ^ 2 := by nlinarith
  omega

/-- The second and third entries of the returned triple measure the
same execution that produced its residue. Failed parents and both children
are charged. The caller supplies an attempt function, not an answer. -/
noncomputable def execute (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat)
    (run : ∀ component : RuntimeComponent (ZMod p), RuntimeAttempt (poly p (baseCurve a b)) component) :
    Option (Nat × Nat × Nat) := do
  let component ← initialComponent p a b ell
  let residue ← retryTrace (poly p (baseCurve a b)) run component
  some (residue, attempts (poly p (baseCurve a b)) run component,
    treeQueries (poly p (baseCurve a b)) run (attemptQueries backend p (baseCurve a b) a ell) component)

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

theorem generated_odd_retry_with_budgets (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (m actual : Nat) (largeField : 3 < p) (odd : p % 2 = 1) (twoNonzero : (2 : K) ≠ 0)
    (actualBound : actual < 2 * m + 1) (squarefree : Squarefree (original p a b m))
    (geometry : SchoofSourceRetry.Geometry p (algebraMap (ZMod p) K) (original p a b m)
      (baseCurve a b) a b (2 * m + 1) actual)
    (positive : 0 < m) (primeToField : ((2 * m + 1 : Nat) : ZMod p) ≠ 0) :
    let run := oddAttempt backend p a b m actual odd twoNonzero actualBound squarefree geometry
    let degree := ((2 * m + 1) ^ 2 - 1) / 2
    ∃ restarts tests,
      execute backend p a b (2 * m + 1) run = some (actual, restarts, tests) ∧
        restarts ≤ 4 * degree - 1 ∧
          tests ≤ (4 * degree - 1) * (8 * Nat.size (p % (2 * m + 1)) + 10 * (2 * m + 1)) := by
  let run := oddAttempt backend p a b m actual odd twoNonzero actualBound squarefree geometry
  let state : RuntimeComponent (ZMod p) := ⟨normalize (original p a b m), none⟩
  have initialized : initialComponent p a b (2 * m + 1) = some state :=
    initial_component_correct p a b (2 * m + 1) largeField (by omega) (by omega) primeToField
  have valid := initial_component_valid p a b (2 * m + 1) largeField (by omega) (by omega)
    primeToField state initialized
  have retry := odd_retry_correct_with_budget backend p a b m actual odd twoNonzero
    actualBound squarefree geometry state valid
  have queries := normalized_odd_retry_with_query_budget backend p a b m actual odd twoNonzero
    actualBound squarefree geometry positive primeToField
  have degree : (original p a b m).natDegree = ((2 * m + 1) ^ 2 - 1) / 2 :=
    SchoofOddDegree.odd_classical_degree p a b (2 * m + 1) ⟨m, rfl⟩ primeToField
  refine ⟨attempts (poly p (baseCurve a b)) run state,
    treeQueries (poly p (baseCurve a b)) run (attemptQueries backend p (baseCurve a b) a (2 * m + 1)) state,
    ?_, ?_, ?_⟩
  · simp [execute, initialized, run, retry.1]
  · have weightEq : 2 * weight state = 4 * (((2 * m + 1) ^ 2 - 1) / 2) := by
      simp only [weight, state, Option.isNone_none, ↓reduceIte, Polynomial.natDegree_normalize]
      change 2 * ((original p a b m).natDegree * 2) = _
      rw [degree]
      omega
    simpa only [weightEq] using retry.2
  · simpa only [degree] using queries.2

end Cryptopals.SchoofGeneratedRetry
