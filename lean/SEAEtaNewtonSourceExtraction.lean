import SEAEtaNewtonNormSource
import SEAEtaIntegerPolynomial59
import SEAEtaExtractionRowCorrectness
import SEAEtaExtractionBasis

set_option autoImplicit false

/-! Both actual extraction inputs have the proved polynomial representation.
The computed j basis, retained cells and complete positive residuals are
identified with the integer norm/trace theory, also over composite rings. -/
namespace Cryptopals.SEAEtaNewtonSourceExtraction

open SEASeriesReductionWork SEASeriesStreams SEAEtaNewtonSourceInputs
open SEAEtaNewtonNormSource SEAEtaIntegerExtraction59 SEAEtaJTriangular SEAEtaJUnit

abbrev precision := SEAEtaParameterBounds.precision
def pole (ell i : Nat) : Nat := i*SEAEtaParameters.sourceV ell/ell

def basis (context : Context) (ell verification : Nat) : Nat→Nat→Int :=
  SEAEtaExtractionBasis.data context (precision ell verification) (SEAEtaParameters.sourceV ell)

def newton (context : Context) (ell verification : Nat) : SEAEtaNewtonLoop.Report :=
  SEAEtaNewtonLoop.compute context .series (config context ell verification) (sums context ell verification)

def normInput (context : Context) (ell verification i : Nat) : List Int :=
  (newton context ell verification).history i

def traceRow (context : Context) (ell verification i : Nat) : SEAEtaExtractionRowWork.Report :=
  SEAEtaExtractionRowWork.compute context (sums context ell verification i) (basis context ell verification)
    (precision ell verification) (pole ell i)

def normRow (context : Context) (ell verification i : Nat) : SEAEtaExtractionRowWork.Report :=
  SEAEtaExtractionRowWork.compute context (normInput context ell verification i) (basis context ell verification)
    (precision ell verification) (pole ell i)

variable {R : Type*} [CommRing R]

theorem actual_basis (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (ell verification i : Nat) [NeZero ell] (stage : i ≤ ell+1) :
    SEAEtaExtractionSemantics.BasisAgrees f (jUnitCoefficient (R := R))
      (basis context ell verification) (precision ell verification) (pole ell i) :=
  SEAEtaExtractionBasis.formal_basis f context preserves _ _ _
    (SEAEtaParameterBounds.precision_positive ell verification)
    (selected_weights context ell verification i (NeZero.pos ell) stage)

theorem trace_future {R : Type*} [CommRing R] (ell verification i n : Nat) (outside : pole ell i < n) :
    SEAEtaIntegralTrace59.traceCoefficient (R := R) ell verification i n=0 :=
  SEAEtaJExtraction.extracted_future_zero _ _ _ _ n
    (by change SEAEtaPolynomialSeries.sourceWeight ell i < n at outside; omega)

theorem norm_future (ell verification : Nat) [NeZero ell] (i n : Nat) (outside : pole ell i < n) :
    extractedIntegerRow ell verification i n=0 :=
  SEAEtaJExtraction.extracted_future_zero _ _ _ _ n
    (by change SEAEtaPolynomialSeries.sourceWeight ell i < n at outside; omega)

theorem trace_representation (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (ell verification i n : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (stage : i ≤ ell+1) (inside : n < precision ell verification) :
    normalizedPolynomialCell (jUnitCoefficient (R := R))
      (SEAEtaIntegralTrace59.traceCoefficient (R := R) ell verification i) (pole ell i) n=
      f ((sums context ell verification i).getD n 0) := by
  have source : f ((sums context ell verification i).getD n 0)=
      SEAEtaFiniteHostLoop.finiteTargetCell (R := R) ell (SEAEtaParameters.sourceS ell)
        (SEAEtaParameters.sourceV ell) i (precision ell verification) n := by
    by_cases zero : i=0
    · subst i; exact source_zero_cell f context ell verification n
    · exact source_cell f context preserves ell verification i n (by omega) stage inside
  rw [source]
  exact (sub_eq_zero.mp (SEAEtaIntegerPolynomial59.polynomial_trace_residual_zero
    (R := R) ell verification i n stage inside)).symm

theorem norm_representation (f : Int→+*R) (ell verification i n : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (stage : i ≤ ell+1) (inside : n < precision ell verification) :
    normalizedPolynomialCell (jUnitCoefficient (R := R))
      (fun k => f (extractedIntegerRow ell verification i k)) (pole ell i) n=
      f (integerCoefficients ell verification i n) := by
  have integral := (sub_eq_zero.mp (integer_retained_residual_zero ell verification i n stage inside)).symm
  have mapped := congrArg f integral
  rw [SEAEtaCoefficientNaturality59.normalized_cell_map] at mapped
  have unitMap : (fun k => f (jUnitCoefficient (R := Int) k))=jUnitCoefficient (R := R) :=
    funext (SEAEtaCoefficientNaturality59.j_unit_map f)
  rwa [unitMap] at mapped

theorem trace_solution (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (ell verification i : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (stage : i ≤ ell+1) :
    (fun n => f ((SEAEtaExtractionRowWork.core context (sums context ell verification i)
      (basis context ell verification) (precision ell verification) (pole ell i)).coeff n))=
        SEAEtaIntegralTrace59.traceCoefficient (R := R) ell verification i ∧
      ∀ n < precision ell verification,f ((SEAEtaExtractionRowWork.core context (sums context ell verification i)
        (basis context ell verification) (precision ell verification) (pole ell i)).residual n)=0 :=
  SEAEtaExtractionRowCorrectness.polynomial_solution f context preserves _ _ _ _ _
    (SEAEtaParameterBounds.weight_inside ell verification i (NeZero.pos ell) stage)
    (actual_basis f context preserves ell verification i stage) j_unit_constant _
    (trace_future ell verification i) (fun n inside => trace_representation f context preserves ell verification i n stage inside)

theorem integer_trace_accepted (context : Context) (ell verification i : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=none) (stage : i ≤ ell+1) :
    (traceRow context ell verification i).failure=none :=
  (SEAEtaExtractionRowWork.accepted_iff context _ _ _ _).mpr
    (trace_solution (RingHom.id Int) context (integer_normalization context mode) ell verification i stage).2

theorem modular_trace_accepted (context : Context) (ell verification i p : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=some p) (stage : i ≤ ell+1) :
    (traceRow context ell verification i).failure=none :=
  SEAEtaExtractionRowCorrectness.accepted_modular context p _ _ _ _ _ mode
    (SEAEtaParameterBounds.weight_inside ell verification i (NeZero.pos ell) stage)
    (actual_basis (Int.castRingHom (ZMod p)) context (modular_normalization context p mode) ell verification i stage)
    j_unit_constant _ (trace_future ell verification i)
    (fun n inside => trace_representation (Int.castRingHom (ZMod p)) context (modular_normalization context p mode)
      ell verification i n stage inside)

theorem trace_candidates (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (ell verification i degree : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (stage : i ≤ ell+1) (inside : degree ≤ pole ell i) :
    f ((traceRow context ell verification i).candidate.getD degree 0)=
      SEAEtaIntegralTrace59.traceCoefficient (R := R) ell verification i (pole ell i-degree) :=
  SEAEtaExtractionRowCorrectness.recovered_coefficients f context preserves _ _ _ _ _ degree
    (SEAEtaParameterBounds.weight_inside ell verification i (NeZero.pos ell) stage)
    (actual_basis f context preserves ell verification i stage) j_unit_constant _
    (trace_future ell verification i) (fun n before => trace_representation f context preserves ell verification i n stage before) inside

theorem integer_norm_solution (context : Context) (ell verification i : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=none) (stage : i ≤ ell+1) :
    (SEAEtaExtractionRowWork.core context (normInput context ell verification i) (basis context ell verification)
      (precision ell verification) (pole ell i)).coeff=extractedIntegerRow ell verification i ∧
      ∀ n < precision ell verification,(SEAEtaExtractionRowWork.core context (normInput context ell verification i)
        (basis context ell verification) (precision ell verification) (pole ell i)).residual n=0 := by
  exact SEAEtaExtractionRowCorrectness.polynomial_solution (RingHom.id Int) context (integer_normalization context mode)
    _ _ _ _ _ (SEAEtaParameterBounds.weight_inside ell verification i (NeZero.pos ell) stage)
    (actual_basis (RingHom.id Int) context (integer_normalization context mode) ell verification i stage) j_unit_constant _
    (norm_future ell verification i) (fun n inside =>
      (norm_representation (RingHom.id Int) ell verification i n stage inside).trans
        (integer_cells context ell verification i n mode stage inside).symm)

theorem modular_norm_solution (context : Context) (ell verification i p : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=some p)
    (units : ∀ j,0 < j → j ≤ ell+1 → j.Coprime p) (stage : i ≤ ell+1) :
    (fun n => ((SEAEtaExtractionRowWork.core context (normInput context ell verification i) (basis context ell verification)
      (precision ell verification) (pole ell i)).coeff n : ZMod p))=
        (fun n => (extractedIntegerRow ell verification i n : ZMod p)) ∧
      ∀ n < precision ell verification,((SEAEtaExtractionRowWork.core context (normInput context ell verification i)
        (basis context ell verification) (precision ell verification) (pole ell i)).residual n : ZMod p)=0 :=
  SEAEtaExtractionRowCorrectness.polynomial_solution (Int.castRingHom (ZMod p)) context (modular_normalization context p mode)
    _ _ _ _ _ (SEAEtaParameterBounds.weight_inside ell verification i (NeZero.pos ell) stage)
    (actual_basis (Int.castRingHom (ZMod p)) context (modular_normalization context p mode) ell verification i stage) j_unit_constant _
    (fun n outside => by rw [norm_future ell verification i n outside]; exact Int.cast_zero)
    (fun n inside => (norm_representation (Int.castRingHom (ZMod p)) ell verification i n stage inside).trans
      (modular_cells context ell verification p i n mode units stage inside).symm)

theorem integer_norm_accepted (context : Context) (ell verification i : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=none) (stage : i ≤ ell+1) :
    (normRow context ell verification i).failure=none :=
  (SEAEtaExtractionRowWork.accepted_iff context _ _ _ _).mpr
    (integer_norm_solution context ell verification i mode stage).2

theorem modular_norm_accepted (context : Context) (ell verification i p : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=some p)
    (units : ∀ j,0 < j → j ≤ ell+1 → j.Coprime p) (stage : i ≤ ell+1) :
    (normRow context ell verification i).failure=none :=
  SEAEtaExtractionRowCorrectness.accepted_modular context p _ _ _ _ _ mode
    (SEAEtaParameterBounds.weight_inside ell verification i (NeZero.pos ell) stage)
    (actual_basis (Int.castRingHom (ZMod p)) context (modular_normalization context p mode) ell verification i stage) j_unit_constant _
    (fun n outside => by rw [norm_future ell verification i n outside]; exact Int.cast_zero)
    (fun n inside => (norm_representation (Int.castRingHom (ZMod p)) ell verification i n stage inside).trans
      (modular_cells context ell verification p i n mode units stage inside).symm)

theorem retained_residual_cell (context : Context) (input : List Int) (basis : Nat→Nat→Int)
    (precision weight n : Nat) (inside : n < precision) :
    (SEAEtaExtractionRowWork.compute context input basis precision weight).residual.getD n 0=
      (SEAEtaExtractionRowWork.core context input basis precision weight).residual n := by
  rw [List.getD_eq_getElem _ _ (by rw [SEAEtaExtractionRowWork.residual_length]; exact inside)]
  exact List.getElem_ofFn _

theorem integer_norm_residual (context : Context) (ell verification i n : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=none)
    (stage : i ≤ ell+1) (inside : n < precision ell verification) :
    (normRow context ell verification i).residual.getD n 0=0 := by
  rw [normRow,retained_residual_cell _ _ _ _ _ n inside]
  exact (integer_norm_solution context ell verification i mode stage).2 n inside

theorem modular_norm_residual (context : Context) (ell verification i p n : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=some p)
    (units : ∀ j,0 < j → j ≤ ell+1 → j.Coprime p) (stage : i ≤ ell+1)
    (inside : n < precision ell verification) :
    ((normRow context ell verification i).residual.getD n 0 : ZMod p)=0 := by
  rw [normRow,retained_residual_cell _ _ _ _ _ n inside]
  exact (modular_norm_solution context ell verification i p mode units stage).2 n inside

end Cryptopals.SEAEtaNewtonSourceExtraction
