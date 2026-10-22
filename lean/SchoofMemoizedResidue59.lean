import SchoofDivisionMemo
import SchoofPrimeResidue

set_option autoImplicit false

namespace Cryptopals.SchoofMemoizedResidue59

open SchoofTorsionRing SchoofIntBridge SchoofDivisionMemo
open SchoofPreparedHost SchoofSplitTermination SchoofSourceSplitSelection
open SchoofSplitComplexity SchoofRetryQueryBudget SchoofPrimeResidue
open SchoofOddSourceRetry

noncomputable def divisionModulusMemo (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) : Option (List Int) := do
  let coefficients ← divisionPolynomialMemo p a b ell
  SchoofModulusSource.normalizeModulus p coefficients

theorem division_modulus_memo_eq_free (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) (largeField : 3 < p) :
    divisionModulusMemo p a b ell =
      SchoofModulusSource.divisionModulusFree p a b ell := by
  rw [← SchoofModulusSource.division_modulus_eq_free p largeField a b ell]
  simp only [divisionModulusMemo, SchoofModulusSource.divisionModulus,
    divisionPolynomialMemo_eq p a b ell largeField]

noncomputable def initialComponentMemo (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) : Option (RuntimeComponent (ZMod p)) :=
  (divisionModulusMemo p a b ell).map fun coefficients => ⟨poly p coefficients, none⟩

theorem initial_component_memo_eq (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) (largeField : 3 < p) :
    initialComponentMemo p a b ell = SchoofGeneratedRetry.initialComponent p a b ell := by
  simp only [initialComponentMemo, SchoofGeneratedRetry.initialComponent,
    division_modulus_memo_eq_free p a b ell largeField]

noncomputable def executeMemo (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat)
    (run : ∀ component : RuntimeComponent (ZMod p),
      RuntimeAttempt (poly p (baseCurve a b)) component) : Option (Nat × Nat × Nat) := do
  let component ← initialComponentMemo p a b ell
  let value ← retryTrace (poly p (baseCurve a b)) run component
  some (value, attempts (poly p (baseCurve a b)) run component,
    treeQueries (poly p (baseCurve a b)) run
      (attemptQueries backend p (baseCurve a b) a ell) component)

theorem execute_memo_eq (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) (largeField : 3 < p)
    (run : ∀ component : RuntimeComponent (ZMod p),
      RuntimeAttempt (poly p (baseCurve a b)) component) :
    executeMemo backend p a b ell run = SchoofGeneratedRetry.execute backend p a b ell run := by
  simp only [executeMemo, SchoofGeneratedRetry.execute,
    initial_component_memo_eq p a b ell largeField]

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

noncomputable def residueMemo (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (step : Auxiliary p) : Option (Nat × Nat × Nat) :=
  letI := short_curve_isElliptic (K := K) p a b
  letI : (shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic :=
    inferInstanceAs ((QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic)
  let squarefree := SchoofGeneralTorsion.division_polynomial_squarefree p a b
    step.ell step.primeToField
  let run := SchoofRawAttempt.oddAttempt backend p a b step.m
    (two_nonzero (K := K) p largeField) squarefree
  executeMemo backend p a b step.ell run

theorem residue_memo_eq (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (step : Auxiliary p) :
    residueMemo (K := K) backend p a b largeField step =
      residue (K := K) backend p a b largeField step := by
  unfold residueMemo residue
  exact execute_memo_eq backend p a b step.ell largeField _

/-- Every admissible odd-prime scan computes the actual Frobenius residue
    through memoized coefficients, with no supplied residue or order premise. -/
theorem residue_memo_correct (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (step : Auxiliary p) :
    let degree := (step.ell ^ 2 - 1) / 2
    ∃ attempts tests,
      residueMemo (K := K) backend p a b largeField step =
        some ((SchoofGeneralFrobenius.actualTrace p a b % (step.ell : Int)).toNat,
          attempts, tests) ∧
      attempts ≤ 4 * degree - 1 ∧
      tests ≤ (4 * degree - 1) * (8 * Nat.size (p % step.ell) + 10 * step.ell) := by
  rw [residue_memo_eq backend p a b largeField step]
  exact residue_correct (K := K) backend p a b largeField step

end Cryptopals.SchoofMemoizedResidue59
