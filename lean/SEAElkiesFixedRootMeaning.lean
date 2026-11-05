import SEAElkiesFixedRootWork
import SEAEtaRootSelection59
import Mathlib.FieldTheory.Separable

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1800000

/-! Exact algebra of the computed fixed-root filter. Its output divides
both input polynomials and X^p-X, is nonzero monic, squarefree and split
over the prime field. Its distinct field roots are exactly the original
fiber's field roots; no favorable degree or rational root is presumed. -/
namespace Cryptopals.SEAElkiesFixedRootMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofFixedCanonicalArrays
open SEAElkiesFixedInput SEAElkiesFixedRootWork

theorem scaled_divides {F : Type*} [Field F] (g a : F[X]) (scalar : F)
    (nonzero : scalar≠0) (divides : g ∣ a) : g*C scalar ∣ a := by
  obtain ⟨quotient,rfl⟩ := divides
  refine ⟨C scalar⁻¹*quotient,?_⟩
  calc
    g*quotient=g*(C scalar*C scalar⁻¹)*quotient := by
      rw [←Polynomial.C_mul,mul_inv_cancel₀ nonzero,Polynomial.C_1,_root_.mul_one]
    _=(g*C scalar)*(C scalar⁻¹*quotient) := by ring

theorem source_divides (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    denote p (sourceMonicGcd p left right) ∣ denote p left ∧
      denote p (sourceMonicGcd p left right) ∣ denote p right := by
  have leftDivides := EuclideanDomain.gcd_dvd_right (denote p right) (denote p left)
  have rightDivides := EuclideanDomain.gcd_dvd_left (denote p right) (denote p left)
  rcases sourceMonicGcd_spec p left right with ⟨zero,gcdZero⟩ | ⟨_,scalar,nonzero,scaled⟩
  · change denote p (sourceMonicGcd p left right)=0 at zero
    change EuclideanDomain.gcd (denote p right) (denote p left)=0 at gcdZero
    rw [gcdZero] at leftDivides rightDivides
    rw [zero]
    exact ⟨leftDivides,rightDivides⟩
  · change denote p (sourceMonicGcd p left right)=EuclideanDomain.gcd (denote p right) (denote p left)*C scalar at scaled
    rw [scaled]
    exact ⟨scaled_divides _ _ scalar nonzero leftDivides,scaled_divides _ _ scalar nonzero rightDivides⟩

theorem output_divides_inputs (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    denote p (compute csharp p ell input).value ∣ polynomial p ell input ∧
      denote p (compute csharp p ell input).value ∣ X^p%polynomial p ell input-X := by
  have divides := source_divides p input.coefficients (SEAElkiesFixedDifferenceWork.compute csharp p ell input).value
  rw [←value_exact csharp p ell input,SEAElkiesFixedDifferenceWork.polynomial_value] at divides
  exact divides

theorem output_monic (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (denote p (compute csharp p ell input).value).Monic := by
  rw [value_exact]
  rcases sourceMonicGcd_spec p input.coefficients (SEAElkiesFixedDifferenceWork.compute csharp p ell input).value with
    ⟨_,gcdZero⟩ | ⟨monic,_,_,_⟩
  · have divides := EuclideanDomain.gcd_dvd_right
      (denote p (SEAElkiesFixedDifferenceWork.compute csharp p ell input).value) (polynomial p ell input)
    change EuclideanDomain.gcd (denote p (SEAElkiesFixedDifferenceWork.compute csharp p ell input).value)
      (polynomial p ell input)=0 at gcdZero
    rw [gcdZero] at divides
    exact False.elim ((polynomial_degree_monic p ell input).2.ne_zero (zero_dvd_iff.mp divides))
  · exact monic

theorem output_divides_frobenius (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    denote p (compute csharp p ell input).value ∣ (X^p-X : (ZMod p)[X]) := by
  have divides := output_divides_inputs csharp p ell input
  have reconstruct : (X^p-X : (ZMod p)[X])=polynomial p ell input*(X^p/polynomial p ell input)+
      (X^p%polynomial p ell input-X) := by
    calc
      _=(X^p%polynomial p ell input+polynomial p ell input*(X^p/polynomial p ell input))-X := by
        rw [EuclideanDomain.mod_add_div]
      _=_ := by ring
  rw [reconstruct]
  exact dvd_add (dvd_mul_of_dvd_left divides.1 _) divides.2

theorem root_iff (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) (x : ZMod p) :
    (denote p (compute csharp p ell input).value).IsRoot x ↔ (polynomial p ell input).IsRoot x := by
  rw [value_exact]
  change (fromCoefficients (castCoefficients p (sourceMonicGcd p input.coefficients
    (SEAElkiesFixedDifferenceWork.compute csharp p ell input).value))).IsRoot x ↔ (polynomial p ell input).IsRoot x
  rw [SEAEtaRootSelection59.source_gcd_root_iff]
  constructor
  · intro roots
    exact roots.1
  · intro root
    refine ⟨root,?_⟩
    change (denote p (SEAElkiesFixedDifferenceWork.compute csharp p ell input).value).IsRoot x
    rw [SEAElkiesFixedDifferenceWork.polynomial_value]
    have rootValue : Polynomial.eval x (polynomial p ell input)=0 := root
    have division := congrArg (Polynomial.eval x) (EuclideanDomain.mod_add_div (X^p) (polynomial p ell input))
    simp only [Polynomial.eval_add,Polynomial.eval_mul,Polynomial.eval_pow,Polynomial.eval_X,rootValue,zero_mul,add_zero] at division
    change Polynomial.eval x (X^p%polynomial p ell input-X)=0
    rw [Polynomial.eval_sub,Polynomial.eval_X,division,ZMod.pow_card,sub_self]

theorem frobenius_separable (p : Nat) [Fact (Nat.Prime p)] : (X^p-X : (ZMod p)[X]).Separable := by
  simpa only [Polynomial.C_1,_root_.one_mul,Polynomial.C_neg,Polynomial.C_0,_root_.neg_one_mul,add_zero,sub_eq_add_neg] using
    Polynomial.separable_C_mul_X_pow_add_C_mul_X_add_C (1 : ZMod p) (-1) 0 (n := p) (by simp)
      (isUnit_iff_ne_zero.mpr (by simp))

theorem output_separable (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (denote p (compute csharp p ell input).value).Separable :=
  (frobenius_separable p).of_dvd (output_divides_frobenius csharp p ell input)

theorem output_squarefree (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    Squarefree (denote p (compute csharp p ell input).value) := (output_separable csharp p ell input).squarefree

theorem frobenius_splits (p : Nat) [Fact (Nat.Prime p)] : (X^p-X : (ZMod p)[X]).Splits := by
  have roots : (X^p-X : (ZMod p)[X]).roots=Finset.univ.val := by
    simpa only [ZMod.card] using FiniteField.roots_X_pow_card_sub_X (ZMod p)
  have degree := FiniteField.X_pow_card_sub_X_natDegree_eq (ZMod p) (Fact.out : Nat.Prime p).one_lt
  rw [Polynomial.splits_iff_card_roots,roots,←Finset.card_def,Finset.card_univ,degree,ZMod.card]

theorem output_splits (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (denote p (compute csharp p ell input).value).Splits :=
  (frobenius_splits p).of_dvd (FiniteField.X_pow_card_sub_X_ne_zero (ZMod p) (Fact.out : Nat.Prime p).one_lt)
    (output_divides_frobenius csharp p ell input)

theorem output_degree_bound (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (denote p (compute csharp p ell input).value).natDegree ≤ ell+1 := by
  apply (Polynomial.natDegree_le_iff_coeff_eq_zero).mpr
  intro index beyond
  exact fromCoefficients_coeff_outside _ index (by
    rw [castCoefficients_length]
    have length := output_length csharp p ell input
    omega)

theorem distinct_root_count (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (denote p (compute csharp p ell input).value).roots.toFinset.card=
      (denote p (compute csharp p ell input).value).natDegree := by
  rw [Multiset.toFinset_card_of_nodup (Polynomial.nodup_roots (output_separable csharp p ell input)),
    ←(output_splits csharp p ell input).natDegree_eq_card_roots]

theorem distinct_root_bound (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (denote p (compute csharp p ell input).value).roots.toFinset.card ≤ ell+1 := by
  rw [distinct_root_count]
  exact output_degree_bound csharp p ell input

end Cryptopals.SEAElkiesFixedRootMeaning
