import BiasedLllHeight62
import Mathlib.Algebra.BigOperators.Pi

set_option autoImplicit false
set_option Elab.async false

/-! Linear independence of the exact source rows, with the nonzero scale
and modulus premises visible in the theorem statement. -/
namespace Cryptopals.BiasedLllIndependence62

open BiasedSourceLattice62 (diagonal slope offset)
open BiasedFlatEmbedding62 (flatten rowBasis)

private def sourceRatBasis {n : Nat} (scale q : Int) (t u : Fin n → Int)
    (row : Fin n ⊕ Fin 2) : Fin (n + 2) → Rat :=
  LllReductionState62.rationalize
    (flatten (BiasedLatticeRowOperations62.basis scale q t u row))

private theorem diagonal_middle {n : Nat} (scale q : Int) (t u : Fin n → Int)
    (row : Fin n) :
    sourceRatBasis scale q t u (.inl row) (Fin.natAdd n (0 : Fin 2)) = 0 := by
  simp [sourceRatBasis, LllReductionState62.rationalize, flatten,
    BiasedLatticeRowOperations62.basis, diagonal]

private theorem diagonal_last {n : Nat} (scale q : Int) (t u : Fin n → Int)
    (row : Fin n) :
    sourceRatBasis scale q t u (.inl row) (Fin.natAdd n (1 : Fin 2)) = 0 := by
  simp [sourceRatBasis, LllReductionState62.rationalize, flatten,
    BiasedLatticeRowOperations62.basis, diagonal]

private theorem slope_middle {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    sourceRatBasis scale q t u (.inr 0) (Fin.natAdd n (0 : Fin 2)) = 1 := by
  simp [sourceRatBasis, LllReductionState62.rationalize, flatten,
    BiasedLatticeRowOperations62.basis, slope]

private theorem slope_last {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    sourceRatBasis scale q t u (.inr 0) (Fin.natAdd n (1 : Fin 2)) = 0 := by
  simp [sourceRatBasis, LllReductionState62.rationalize, flatten,
    BiasedLatticeRowOperations62.basis, slope]

private theorem offset_middle {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    sourceRatBasis scale q t u (.inr 1) (Fin.natAdd n (0 : Fin 2)) = 0 := by
  simp [sourceRatBasis, LllReductionState62.rationalize, flatten,
    BiasedLatticeRowOperations62.basis, offset]

private theorem offset_last {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    sourceRatBasis scale q t u (.inr 1) (Fin.natAdd n (1 : Fin 2)) = (q : Rat) := by
  simp [sourceRatBasis, LllReductionState62.rationalize, flatten,
    BiasedLatticeRowOperations62.basis, offset]

private theorem diagonal_top {n : Nat} (scale q : Int) (t u : Fin n → Int)
    (row column : Fin n) :
    sourceRatBasis scale q t u (.inl row) (Fin.castAdd 2 column) =
      if column = row then ((q * scale : Int) : Rat) else 0 := by
  simp [sourceRatBasis, LllReductionState62.rationalize, flatten,
    BiasedLatticeRowOperations62.basis, diagonal]

private theorem source_independent {n : Nat} (scale q : Int) (t u : Fin n → Int)
    (nonzeroScale : scale ≠ 0) (nonzeroModulus : q ≠ 0) :
    LinearIndependent Rat (sourceRatBasis scale q t u) := by
  classical
  apply Fintype.linearIndependent_iff.mpr
  intro weights vanished row
  have component (column : Fin (n + 2)) :
      (∑ index, weights index * sourceRatBasis scale q t u index column) = 0 := by
    have evaluated := congrArg (fun vector : Fin (n + 2) → Rat => vector column) vanished
    simpa only [Finset.sum_apply, Pi.smul_apply, smul_eq_mul, Pi.zero_apply] using evaluated
  have lastEquation : weights (.inr 1) * (q : Rat) = 0 := by
    simpa [Fintype.sum_sum_type, Fin.sum_univ_two, diagonal_last, slope_last,
      offset_last] using component (Fin.natAdd n (1 : Fin 2))
  have modulusRat : (q : Rat) ≠ 0 := by exact_mod_cast nonzeroModulus
  have offsetZero : weights (.inr 1) = 0 :=
    (mul_eq_zero.mp lastEquation).resolve_right modulusRat
  have middleZero : weights (.inr 0) = 0 := by
    have equation := component (Fin.natAdd n (0 : Fin 2))
    simpa [Fintype.sum_sum_type, Fin.sum_univ_two, diagonal_middle,
      slope_middle, offset_middle] using equation
  have diagonalZero (column : Fin n) : weights (.inl column) = 0 := by
    have equation := component (Fin.castAdd 2 column)
    have pivot : weights (.inl column) * (((q * scale : Int) : Rat)) = 0 := by
      simpa [Fintype.sum_sum_type, Fin.sum_univ_two, diagonal_top,
        middleZero, offsetZero] using equation
    have pivotNonzero : ((q * scale : Int) : Rat) ≠ 0 := by
      exact_mod_cast (mul_ne_zero nonzeroModulus nonzeroScale)
    exact (mul_eq_zero.mp pivot).resolve_right pivotNonzero
  cases row with
  | inl index => exact diagonalZero index
  | inr index =>
      fin_cases index
      · exact middleZero
      · exact offsetZero

theorem row_basis_independent {n : Nat} (scale q : Int) (t u : Fin n → Int)
    (nonzeroScale : scale ≠ 0) (nonzeroModulus : q ≠ 0) :
    LinearIndependent Rat
      (fun row : Fin (n + 2) =>
        LllReductionState62.rationalize (rowBasis scale q t u row)) := by
  apply (linearIndependent_equiv
    (finSumFinEquiv : Fin n ⊕ Fin 2 ≃ Fin (n + 2))).mp
  have same : (fun row : Fin n ⊕ Fin 2 =>
      LllReductionState62.rationalize
        (rowBasis scale q t u (finSumFinEquiv row))) = sourceRatBasis scale q t u := by
    funext row
    simp [rowBasis, sourceRatBasis]
  change LinearIndependent Rat (fun row : Fin n ⊕ Fin 2 =>
    LllReductionState62.rationalize (rowBasis scale q t u (finSumFinEquiv row)))
  rw [same]
  exact source_independent scale q t u nonzeroScale nonzeroModulus

theorem reduced_member_and_polynomial_bit_work {n : Nat} (scale q d : Int)
    (m t u bias : Fin n → Int)
    (equations : ∀ i, d * t i = u i + bias i + m i * q)
    (nonzeroScale : scale ≠ 0) (nonzeroModulus : q ≠ 0) :
    let source := rowBasis scale q t u
    let independent := row_basis_independent scale q t u nonzeroScale nonzeroModulus
    let result := LllCompleteReduction62.reduceIndependent source independent
    LllReducedPrefix62.IsReduced result.state ∧
      BiasedFlatEmbedding62.flattenLinear (fun i => -(bias i * scale), -d, q) ∈
        IntegerLatticeRowOperations.lattice result.state.basis ∧
      LllPolynomialWork62.cost source independent
          (BiasedLllHeight62.entryHeight scale q t u) ≤
        LllPolynomialWork62.polynomialBound
          (LllPolynomialWork62.inputSize (n + 2) (n + 2)
            (BiasedLllHeight62.entryHeight scale q t u)) := by
  exact BiasedLllHeight62.reduced_member_and_bitlength_work scale q d m t u bias
    equations (row_basis_independent scale q t u nonzeroScale nonzeroModulus)

end Cryptopals.BiasedLllIndependence62
