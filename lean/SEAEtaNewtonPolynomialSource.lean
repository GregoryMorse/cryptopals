import SEAEtaNewtonPolynomialInputs
import SEAEtaNewtonTotalBridge
import SEAEtaNewtonLoopRecovery

set_option autoImplicit false

/-! The polynomial-first cache discharges the integral polynomial Newton
identity. Exactness and returned coefficient arrays follow from the actual
eta norm, including composite rings with unit denominators. -/
namespace Cryptopals.SEAEtaNewtonPolynomialSource

open Polynomial SEASeriesReductionWork SEASeriesStreams SEAEtaNewtonLayout
open SEAEtaNewtonSourceExtraction SEAEtaNewtonPolynomialInputs SEAEtaNewtonSemantics
open SEAEtaNewtonTotalBridge SEAEtaNewtonLoopRecovery

variable {R : Type*} [CommRing R]

def newton (context : Context) (ell verification : Nat) : SEAEtaNewtonLoop.Report :=
  SEAEtaNewtonLoop.compute context .polynomial (polynomialConfig context ell verification)
    (polynomialSums context ell verification)

theorem trace_polynomial_cell (ell verification i n : Nat) :
    (SEAEtaIntegerPolynomial59.tracePolynomial ell verification i).coeff n=
      if n ≤ pole ell i then SEAEtaIntegralTrace59.traceCoefficient (R := Int) ell verification i (pole ell i-n) else 0 := by
  by_cases inside : n ≤ pole ell i
  · rw [ite_eq_left inside]
    change (∑ k∈Finset.range (pole ell i+1),Polynomial.monomial (pole ell i-k)
      (SEAEtaIntegralTrace59.traceCoefficient (R := Int) ell verification i k)).coeff n=_
    rw [Polynomial.finsetSum_coeff,Finset.sum_eq_single (pole ell i-n)]
    · simp only [Polynomial.coeff_monomial,show pole ell i-(pole ell i-n)=n by omega,↓reduceIte]
    · intro k member different
      have within : k ≤ pole ell i := by have := Finset.mem_range.mp member; omega
      simp only [Polynomial.coeff_monomial,show pole ell i-k≠n by omega,↓reduceIte]
    · intro missing
      exact (missing (Finset.mem_range.mpr (by omega))).elim
  · rw [ite_eq_right inside]
    apply Polynomial.coeff_eq_zero_of_natDegree_lt
    exact (SEAEtaIntegerPolynomial59.trace_polynomial_degree ell verification i).trans_lt
      (by change pole ell i < n; omega)

theorem row_polynomial_cell (ell verification : Nat) [NeZero ell] (i n : Nat) :
    (SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n=
      if n ≤ pole ell i then SEAEtaIntegerExtraction59.extractedIntegerRow ell verification i (pole ell i-n) else 0 := by
  by_cases inside : n ≤ pole ell i
  · rw [ite_eq_left inside]
    change (∑ k∈Finset.range (pole ell i+1),Polynomial.monomial k
      (SEAEtaIntegerExtraction59.extractedIntegerRow ell verification i (pole ell i-k))).coeff n=_
    rw [Polynomial.finsetSum_coeff,Finset.sum_eq_single n]
    · simp only [Polynomial.coeff_monomial,↓reduceIte]
    · intro k _ different
      simp only [Polynomial.coeff_monomial,different,↓reduceIte]
    · intro missing
      exact (missing (Finset.mem_range.mpr (by omega))).elim
  · rw [ite_eq_right inside]
    apply Polynomial.coeff_eq_zero_of_natDegree_lt
    exact (SEAEtaIntegerPolynomial59.row_polynomial_degree ell verification i).trans_lt
      (by change pole ell i < n; omega)

theorem source_cell (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (ell verification i n : Nat) [NeZero ell] [Fact (Nat.Prime ell)] (stage : i ≤ ell+1) :
    f ((polynomialSums context ell verification i).getD n 0)=
      f ((SEAEtaIntegerPolynomial59.tracePolynomial ell verification i).coeff n) := by
  rw [cache_row context ell verification i (actual_extraction_accepted context ell verification) stage]
  by_cases inside : n ≤ pole ell i
  · rw [trace_candidates f context preserves ell verification i n stage inside,trace_polynomial_cell,ite_eq_left inside]
    exact (SEAEtaIntegralTrace59.trace_coefficient_map f ell verification i (pole ell i-n)).symm
  · rw [List.getD_eq_default (n := n) (traceRow context ell verification i).candidate 0
      (by change (SEAEtaExtractionRowWork.compute context _ _ _ _).candidate.length ≤ n
          rw [SEAEtaExtractionRowWork.candidate_length]; omega),map_zero,
      trace_polynomial_cell,ite_eq_right inside,map_zero]

theorem polynomial_total (context : Context) (ell verification : Nat) [NeZero ell] (i n : Nat) :
    total .polynomial (polynomialConfig context ell verification)
      (fun j k => (SEAEtaIntegerPolynomial59.tracePolynomial ell verification j).coeff k)
      (fun j k => (SEAEtaIntegerPolynomial59.rowPolynomial ell verification j).coeff k) i i 1 n=
      SEAEtaIntegerPolynomial59.nativeTotal ell verification i n := by
  rw [total_range]
  simp only [term,shift,Nat.zero_le,↓reduceIte,Nat.sub_zero,SEAEtaIntegerPolynomial59.nativeTotal]
  apply Finset.sum_congr rfl
  intro j _
  rw [show 1+j=j+1 by omega]

theorem integer_identity (context : Context) (ell verification : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (i n : Nat) (positive : 0 < i) (stage : i ≤ ell+1) :
    (i : Int)*(SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n=
      -total .polynomial (polynomialConfig context ell verification)
        (fun j k => (SEAEtaIntegerPolynomial59.tracePolynomial ell verification j).coeff k)
        (fun j k => (SEAEtaIntegerPolynomial59.rowPolynomial ell verification j).coeff k) i i 1 n := by
  rw [polynomial_total]
  obtain ⟨zeta,primitive⟩ := SEAEtaNewtonNormSource.primitive_exists ell (NeZero.pos ell)
  exact SEAEtaIntegerPolynomial59.integer_polynomial_cell zeta ell verification primitive i n positive stage

theorem mapped_recurrence (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (ell verification : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (i : Nat) (positive : 0 < i) (stage : i ≤ ell+1) :
    Recurrence .polynomial (polynomialConfig context ell verification)
      (fun j => stream f (polynomialSums context ell verification j))
      (fun j n => f ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification j).coeff n)) i := by
  intro n _
  have mapped := congrArg f (integer_identity context ell verification i n positive stage)
  simp only [map_mul,map_natCast,map_neg,total_map] at mapped
  have transferred : total .polynomial (polynomialConfig context ell verification)
      (fun j => stream f (polynomialSums context ell verification j))
      (fun j k => f ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification j).coeff k)) i i 1 n=
      total .polynomial (polynomialConfig context ell verification)
        (fun j k => f ((SEAEtaIntegerPolynomial59.tracePolynomial ell verification j).coeff k))
        (fun j k => f ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification j).coeff k)) i i 1 n := by
    apply total_prefix_congr _ _ _ _ _ _ i i 1 n (n+1) (by omega) (by omega) (by omega)
    · intro j _ within k _
      exact source_cell f context preserves ell verification j k (within.trans stage)
    · intro j _ k _
      rfl
  rw [transferred]
  exact mapped

theorem mapped_base (f : Int→+*R) (ell verification : Nat) [NeZero ell] [Fact (Nat.Prime ell)] :
    (fun n => f ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification 0).coeff n))=
      SEAEtaPowerStreams.oneStream := by
  have base := (SEAEtaIntegerPolynomial59.polynomial_first_prefix_complete ell verification).1
  funext n
  rw [base]
  simp only [Polynomial.coeff_one,SEAEtaPowerStreams.oneStream]
  split_ifs <;> simp only [map_one,map_zero]

theorem mapped_supported (f : Int→+*R) (context : Context) (ell verification : Nat) [NeZero ell] :
    Supported .polynomial (polynomialConfig context ell verification)
      (fun i n => f ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n)) := by
  intro i _ n outside
  have after : pole ell i < n := by change pole ell i+1 ≤ n at outside; omega
  change f ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n)=0
  rw [row_polynomial_cell,ite_eq_right (by omega),map_zero]

theorem integer_complete (context : Context) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=none) :
    (newton context ell verification).failure=none ∧
      Correct (RingHom.id Int) (fun i n => (SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n)
        (newton context ell verification).history (newton context ell verification).completed :=
  SEAEtaNewtonLoopRecovery.integer_complete context .polynomial _ _ _ mode
    (mapped_base (RingHom.id Int) ell verification) (mapped_supported (RingHom.id Int) context ell verification)
    (fun i positive stage => mapped_recurrence (RingHom.id Int) context (integer_normalization context mode) ell verification i positive stage)

theorem modular_complete (context : Context) (ell verification p : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=some p)
    (units : ∀ j,0 < j → j ≤ ell+1 → j.Coprime p) :
    (newton context ell verification).failure=none ∧
      Correct (Int.castRingHom (ZMod p))
        (fun i n => ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n : ZMod p))
        (newton context ell verification).history (newton context ell verification).completed :=
  SEAEtaNewtonLoopRecovery.composite_complete context .polynomial _ _ p _ mode
    (mapped_base (Int.castRingHom (ZMod p)) ell verification)
    (mapped_supported (Int.castRingHom (ZMod p)) context ell verification) units
    (fun i positive stage => mapped_recurrence (Int.castRingHom (ZMod p)) context (modular_normalization context p mode)
      ell verification i positive stage)

theorem integer_cells (context : Context) (ell verification i n : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=none)
    (stage : i ≤ ell+1) :
    ((newton context ell verification).history i).getD n 0=
      (SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n := by
  obtain ⟨accepted,recovered⟩ := integer_complete context ell verification mode
  have count := (SEAEtaNewtonLoopCounts.complete_success_counts context .polynomial _ _ accepted).1
  have before : i < (newton context ell verification).completed := by
    change (newton context ell verification).completed=(ell+1)+1 at count
    omega
  exact congrFun (recovered i before) n

theorem modular_cells (context : Context) (ell verification p i n : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=some p)
    (units : ∀ j,0 < j → j ≤ ell+1 → j.Coprime p) (stage : i ≤ ell+1) :
    (((newton context ell verification).history i).getD n 0 : ZMod p)=
      ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n : ZMod p) := by
  obtain ⟨accepted,recovered⟩ := modular_complete context ell verification p mode units
  have count := (SEAEtaNewtonLoopCounts.complete_success_counts context .polynomial _ _ accepted).1
  have before : i < (newton context ell verification).completed := by
    change (newton context ell verification).completed=(ell+1)+1 at count
    omega
  exact congrFun (recovered i before) n

end Cryptopals.SEAEtaNewtonPolynomialSource
