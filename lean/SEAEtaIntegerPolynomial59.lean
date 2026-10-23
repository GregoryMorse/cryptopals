import SEAEtaIntegerExtraction59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The polynomial-first manual route computes the same integer rows.
Its trace extraction residuals vanish, every polynomial Newton numerator
is exactly divisible, and its bounded low-first coefficient windows fit. -/
namespace Cryptopals.SEAEtaIntegerPolynomial59

open Polynomial SEAEtaIntegerExtraction59 SEAEtaWeightedPolynomial59 SEAEtaPolynomialNewtonLoop59
open SEAEtaFiniteGeneratorBridge SEAEtaGeneratedRelation59 SEAEtaIntegralTrace59
open SEAEtaPhase SEAEtaJTriangular SEAEtaJUnit SEAEtaWeightedNewtonSpecialization
open SEAEtaPolynomialSeries

noncomputable def rowPolynomial (ell terms : Nat) [NeZero ell] (i : Nat) : Int[X] :=
  ∑ n ∈ Finset.range (sourceWeight ell i+1), monomial n
    (extractedIntegerRow ell terms i (sourceWeight ell i-n))

noncomputable def tracePolynomial (ell terms i : Nat) : Int[X] :=
  ∑ k ∈ Finset.range (sourceWeight ell i+1), monomial (sourceWeight ell i-k)
    (traceCoefficient (R := Int) ell terms i k)

theorem row_polynomial_degree (ell terms : Nat) [NeZero ell] (i : Nat) :
    (rowPolynomial ell terms i).natDegree≤sourceWeight ell i := by
  apply Polynomial.natDegree_sum_le_of_forall_le
  intro n member
  exact (Polynomial.natDegree_monomial_le _).trans (by have := Finset.mem_range.mp member; omega)

theorem trace_polynomial_degree (ell terms i : Nat) :
    (tracePolynomial ell terms i).natDegree≤sourceWeight ell i := by
  apply Polynomial.natDegree_sum_le_of_forall_le
  intro n _
  exact (Polynomial.natDegree_monomial_le _).trans (Nat.sub_le _ _)

theorem row_polynomial_map {F : Type*} [Field F]
    (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell)
    (denominators : ∀ k : Nat, 0<k → k≤ell+1 → (k:F)≠0) (i : Nat) (stage : i≤ell+1) :
    (rowPolynomial ell terms i).map (Int.castRingHom F)=
      polynomialRecover (sourceTracePolynomial ell terms) i := by
  classical
  let p := polynomialRecover (sourceTracePolynomial (F := F) ell terms) i
  have degree : p.natDegree≤sourceWeight ell i :=
    polynomial_recover_degree (sourceWeight ell) (sourceTracePolynomial ell terms)
      (source_trace_degree ell terms) (source_weight_add ell) i
  calc
    _=∑ n ∈ Finset.range (sourceWeight ell i+1), monomial n (p.coeff n) := by
      rw [rowPolynomial,Polynomial.map_sum]
      apply Finset.sum_congr rfl
      intro n member
      have inside : n≤sourceWeight ell i := by have := Finset.mem_range.mp member; omega
      rw [Polynomial.map_monomial]
      congr 1
      change (extractedIntegerRow ell terms i (sourceWeight ell i-n):F)=
        (polynomialRecover (sourceTracePolynomial ell terms) i).coeff n
      have cell := integer_extracted_row_matches_polynomial zeta ell terms primitive denominators
        i (sourceWeight ell i-n) stage
      simpa only [descending,Nat.sub_le,ite_true,Nat.sub_sub_self inside] using cell
    _=p := (Polynomial.as_sum_range' p _ (Nat.lt_succ_of_le degree)).symm

theorem trace_polynomial_map {F : Type*} [Field F] (ell terms i : Nat) :
    (tracePolynomial ell terms i).map (Int.castRingHom F)=sourceTracePolynomial ell terms i := by
  simp only [tracePolynomial,sourceTracePolynomial,Polynomial.map_sum,Polynomial.map_monomial]
  rfl

theorem polynomial_newton_numerator {F : Type*} [Field F]
    (sums : Nat → F[X]) (i : Nat) (positive : 0 < i) (nonzero : (i:F)≠0) :
    Polynomial.C (i:F)*polynomialRecover sums i =
      -(∑ j : Fin i, polynomialRecover sums j.val*sums (i-j.val)) := by
  cases i with
  | zero => omega
  | succ m =>
    let total := ∑ j : Fin (m+1), polynomialRecover sums j.val*sums (m+1-j.val)
    have inverse : Polynomial.C ((m+1:Nat):F)*Polynomial.C (((m+1:Nat):F)⁻¹)=1 := by
      rw [← Polynomial.C_mul,mul_inv_cancel₀ nonzero,Polynomial.C_1]
    rw [polynomialRecover]
    change Polynomial.C ((m+1:Nat):F)*(-total*Polynomial.C (((m+1:Nat):F)⁻¹)) = -total
    calc
      _=(-total)*(Polynomial.C ((m+1:Nat):F)*Polynomial.C (((m+1:Nat):F)⁻¹)) := by ring
      _=_ := by rw [inverse,mul_one]

theorem integer_polynomial_newton (zeta : Complexˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (i : Nat) (positive : 0 < i) (stage : i≤ell+1) :
    Polynomial.C (i:Int)*rowPolynomial ell terms i =
      -(∑ j : Fin i, rowPolynomial ell terms j.val*tracePolynomial ell terms (i-j.val)) := by
  classical
  let f := Int.castRingHom Complex
  have denominators (k : Nat) (nonzero : 0<k) (_ : k≤ell+1) : (k:Complex)≠0 :=
    Nat.cast_ne_zero.mpr (by omega)
  apply Polynomial.map_injective f Int.cast_injective
  calc
    _=Polynomial.C (i:Complex)*polynomialRecover (sourceTracePolynomial ell terms) i := by
      rw [Polynomial.map_mul,Polynomial.map_C,map_natCast,row_polynomial_map zeta ell terms primitive denominators i stage]
    _=-(∑ j : Fin i, polynomialRecover (sourceTracePolynomial ell terms) j.val*
      sourceTracePolynomial ell terms (i-j.val)) :=
        polynomial_newton_numerator _ i positive (Nat.cast_ne_zero.mpr (by omega))
    _=_ := by
      rw [Polynomial.map_neg,Polynomial.map_sum]
      congr 1
      apply Finset.sum_congr rfl
      intro j _
      rw [Polynomial.map_mul,row_polynomial_map zeta ell terms primitive denominators j.val (by omega),trace_polynomial_map]

noncomputable def nativeTotal (ell terms : Nat) [NeZero ell] (i n : Nat) : Int :=
  ∑ j ∈ Finset.range i, convolutionCoefficient (fun k => (tracePolynomial ell terms (j+1)).coeff k)
    (fun k => (rowPolynomial ell terms (i-(j+1))).coeff k) n

private theorem reflected_total {R : Type*} [CommRing R]
    (sums previous : Nat → Nat → R) (i n : Nat) :
    (∑ j : Fin i, convolutionCoefficient (previous j.val) (sums (i-j.val)) n) =
      ∑ j ∈ Finset.range i, convolutionCoefficient (sums (j+1)) (previous (i-(j+1))) n := by
  rw [Fin.sum_univ_eq_sum_range (fun j : Nat => convolutionCoefficient (previous j) (sums (i-j)) n) i]
  rw [← Finset.sum_range_reflect (fun j => convolutionCoefficient (previous j) (sums (i-j)) n) i]
  apply Finset.sum_congr rfl
  intro j member
  have before : j < i := Finset.mem_range.mp member
  rw [show i-1-j=i-(j+1) by omega,show i-(i-(j+1))=j+1 by omega]
  exact convolution_coefficient_comm _ _ _

theorem integer_polynomial_cell (zeta : Complexˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (i n : Nat) (positive : 0 < i) (stage : i≤ell+1) :
    (i:Int)*(rowPolynomial ell terms i).coeff n = -nativeTotal ell terms i n := by
  have coefficient := congrArg (fun P : Int[X] => P.coeff n)
    (integer_polynomial_newton zeta ell terms primitive i positive stage)
  simp only [Polynomial.coeff_C_mul,Polynomial.coeff_neg,Polynomial.finsetSum_coeff] at coefficient
  have product (j : Fin i) : (rowPolynomial ell terms j.val*tracePolynomial ell terms (i-j.val)).coeff n =
      convolutionCoefficient (fun k => (rowPolynomial ell terms j.val).coeff k)
        (fun k => (tracePolynomial ell terms (i-j.val)).coeff k) n := by
    rw [Polynomial.coeff_mul,Finset.Nat.sum_antidiagonal_eq_sum_range_succ_mk]
    rfl
  simp_rw [product] at coefficient
  rw [reflected_total (fun k m => (tracePolynomial ell terms k).coeff m)
    (fun k m => (rowPolynomial ell terms k).coeff m) i n] at coefficient
  exact coefficient

theorem polynomial_first_prefix_complete (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)] :
    rowPolynomial ell terms 0=1 ∧ ∀ i n, 0 < i → i≤ell+1 →
      checkedDivide (-nativeTotal ell terms i n) i=some ((rowPolynomial ell terms i).coeff n) := by
  let z := Complex.exp (2*Real.pi*Complex.I/(ell:Complex))
  let zeta : Complexˣ := Units.mk0 z (Complex.exp_ne_zero _)
  have primitive : IsPrimitiveRoot zeta ell := IsPrimitiveRoot.coe_units_iff.mp
    (Complex.isPrimitiveRoot_exp ell (NeZero.ne ell))
  have denominators (k : Nat) (positive : 0<k) (_ : k≤ell+1) : (k:Complex)≠0 := Nat.cast_ne_zero.mpr (by omega)
  constructor
  · apply Polynomial.map_injective (Int.castRingHom Complex) Int.cast_injective
    rw [row_polynomial_map zeta ell terms primitive denominators 0 (by omega),polynomialRecover,Polynomial.map_one]
  · intro i n positive stage
    rw [← integer_polynomial_cell zeta ell terms primitive i n positive stage]
    exact SEAEtaIntegerSource59.checked_divide_product i positive _

theorem polynomial_trace_residual_zero {R : Type*} [CommRing R]
    (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (i n : Nat) (stage : i≤ell+1) (inside : n<sourcePrecision ell terms) :
    SEAEtaFiniteHostLoop.finiteTargetCell (R := R) ell (SEAEtaParameters.sourceS ell)
      (SEAEtaParameters.sourceV ell) i (sourcePrecision ell terms) n-
        normalizedPolynomialCell (jUnitCoefficient (R := R)) (traceCoefficient (R := R) ell terms i)
          (sourceWeight ell i) n=0 := by
  let z := Complex.exp (2*Real.pi*Complex.I/(ell:Complex))
  let zeta : Complexˣ := Units.mk0 z (Complex.exp_ne_zero _)
  have primitive : IsPrimitiveRoot zeta ell := IsPrimitiveRoot.coe_units_iff.mp
    (Complex.isPrimitiveRoot_exp ell (NeZero.ne ell))
  exact sub_eq_zero.mpr (SEAEtaTraceSeriesIdentity59.ring_target_eq_normalized zeta ell terms i n
    Fact.out primitive stage inside)

end Cryptopals.SEAEtaIntegerPolynomial59
