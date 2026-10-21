import SEAEtaPolynomialIdentity
import Mathlib.Tactic

/-! The executable finite eta-generator row determines the same descending
`j` coefficients as the analytic Newton trace. The primitive-root and stage
conditions are explicit host inputs. -/
namespace Cryptopals.SEAEtaFiniteGeneratorBridge

open SEAEtaPolynomialSeries SEAEtaPolynomialIdentity
open SEAEtaJExtraction SEAEtaJUnit SEAEtaPowerStreams
open SEAEtaHostRow SEAEtaConjugates SEAEtaExceptionalScale
open UpperHalfPlane hiding I

noncomputable def sourcePrecision (ell verificationTerms : ℕ) : ℕ :=
  SEAEtaParameters.sourceV ell + 2 + verificationTerms

noncomputable def finiteTargetCoefficient (zeta : ℂˣ)
    (ell i verificationTerms n : ℕ) : ℂ :=
  let s := SEAEtaParameters.sourceS ell
  let v := SEAEtaParameters.sourceV ell
  let precision := sourcePrecision ell verificationTerms
  let exponent : ℤ := (n : ℤ) - ((i*v/ell : ℕ) : ℤ)
  (∑ r ∈ Finset.range ell,
    twistedConjugate zeta (i*v) r
      (finitePowerStream
        (SEAEtaFormalUnit.sourceUnitCell (R := ℂ) (ell*precision) ell s)
        (ell*precision) i)).coeff ((ell : ℤ)*exponent) +
    (exceptionalConjugate (i*v) (sourceScale (F := ℂ) ell s i)
      (finitePowerStream
        (sourceReciprocal (F := ℂ) ell s precision)
        precision i)).coeff exponent

theorem finite_target_eq_complete (zeta : ℂˣ) (ell i verificationTerms n : ℕ)
    (primitive : IsPrimitiveRoot zeta ell) (positive : 0 < ell)
    (inside : n < sourcePrecision ell verificationTerms) :
    finiteTargetCoefficient zeta ell i verificationTerms n =
      SEAEtaAnalyticFiniteRow.completeCoefficient ell i n := by
  simpa only [finiteTargetCoefficient, sourcePrecision] using
    (SEAEtaAnalyticFiniteRow.finite_row_eq_complete_coefficient
      zeta ell i n (sourcePrecision ell verificationTerms)
      primitive positive (by dsimp [sourcePrecision]; omega) inside)

theorem extracted_prefix_eq_of_target_prefix (unit left right : ℕ → ℂ)
    (weight steps : ℕ) (same : ∀ n < steps, left n = right n) :
    SEAEtaJExtraction.extractedPrefix unit left weight steps =
      SEAEtaJExtraction.extractedPrefix unit right weight steps := by
  induction steps with
  | zero => rfl
  | succ steps ih =>
      have prior := ih (fun n before => same n (by omega))
      simp only [SEAEtaJExtraction.extractedPrefix, prior, same steps (by omega)]

noncomputable def finiteExtractedCoefficient (zeta : ℂˣ)
    (ell i verificationTerms : ℕ) : ℕ → ℂ :=
  SEAEtaJExtraction.extractedPrefix
    (jUnitCoefficient (R := ℂ))
    (finiteTargetCoefficient zeta ell i verificationTerms)
    (sourceWeight ell i) (sourceWeight ell i+1)

theorem finite_extracted_eq_complete (zeta : ℂˣ)
    (ell i verificationTerms : ℕ)
    (primitive : IsPrimitiveRoot zeta ell) (positive : 0 < ell)
    (stage : i ≤ ell+1) :
    finiteExtractedCoefficient zeta ell i verificationTerms =
      sourceExtractedCoefficient ell i := by
  apply extracted_prefix_eq_of_target_prefix
  intro n before
  have covers : sourceWeight ell i < sourcePrecision ell verificationTerms := by
    simpa only [sourceWeight, sourcePrecision] using
      SEAEtaJTriangular.source_precision_covers_weight
        ell i verificationTerms positive stage
  exact finite_target_eq_complete zeta ell i verificationTerms n
    primitive positive (lt_of_le_of_lt (Nat.lt_succ_iff.mp before) covers)

/-- Under the host's primitive-root and stage checks, the finite row and
binary `j` extraction compute the exact polynomial of the analytic trace. -/
theorem source_trace_eq_finite_generator (zeta : ℂˣ)
    (ell i verificationTerms : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (stage : i ≤ ell+1) (z : ℍ) :
    SEAEtaTraceDescent.frickeTrace ell i z =
      ∑ k ∈ Finset.range (sourceWeight ell i+1),
        finiteExtractedCoefficient zeta ell i verificationTerms k *
          (SEAEtaJAnalytic.analyticJQuotient z)^(sourceWeight ell i-k) := by
  rw [finite_extracted_eq_complete zeta ell i verificationTerms
    primitive (Nat.pos_of_ne_zero (NeZero.ne ell)) stage]
  exact source_trace_eq_extracted_j_polynomial ell i prime z

end Cryptopals.SEAEtaFiniteGeneratorBridge
