import BiasedLllCost62
import Mathlib.Data.Nat.Log

set_option autoImplicit false

/-! An explicit binary entry-height certificate for the finite source matrix. -/
namespace Cryptopals.BiasedLllHeight62

open BiasedFlatEmbedding62 (rowBasis)

def entryMaximum {n : Nat} (scale q : Int) (t u : Fin n → Int) : Nat :=
  Finset.univ.sup fun row : Fin (n + 2) =>
    Finset.univ.sup fun column : Fin (n + 2) =>
      Int.natAbs (rowBasis scale q t u row column)

def entryHeight {n : Nat} (scale q : Int) (t u : Fin n → Int) : Nat :=
  (Nat.log 2 (entryMaximum scale q t u)).succ

theorem entry_le_maximum {n : Nat} (scale q : Int) (t u : Fin n → Int)
    (row column : Fin (n + 2)) :
    Int.natAbs (rowBasis scale q t u row column) ≤ entryMaximum scale q t u := by
  have inner : Int.natAbs (rowBasis scale q t u row column) ≤
      (Finset.univ : Finset (Fin (n + 2))).sup
        (fun j => Int.natAbs (rowBasis scale q t u row j)) :=
    Finset.le_sup (f := fun j => Int.natAbs (rowBasis scale q t u row j))
      (Finset.mem_univ column)
  have outer : (Finset.univ : Finset (Fin (n + 2))).sup
        (fun j => Int.natAbs (rowBasis scale q t u row j)) ≤
      entryMaximum scale q t u :=
    Finset.le_sup (f := fun i => (Finset.univ : Finset (Fin (n + 2))).sup
      (fun j => Int.natAbs (rowBasis scale q t u i j))) (Finset.mem_univ row)
  exact inner.trans outer

theorem entry_height_valid {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    ∀ row column, |rowBasis scale q t u row column| ≤
      (2 : Int) ^ entryHeight scale q t u := by
  intro row column
  have bound : Int.natAbs (rowBasis scale q t u row column) ≤
      (2 : Nat) ^ entryHeight scale q t u :=
    (entry_le_maximum scale q t u row column).trans
      (Nat.lt_pow_succ_log_self Nat.one_lt_two (entryMaximum scale q t u)).le
  have integerBound : ((Int.natAbs (rowBasis scale q t u row column)) : Int) ≤
      (2 : Int) ^ entryHeight scale q t u := by exact_mod_cast bound
  simpa only [Int.natCast_natAbs] using integerBound

theorem reduced_member_and_bitlength_work {n : Nat} (scale q d : Int)
    (m t u bias : Fin n → Int)
    (equations : ∀ i, d * t i = u i + bias i + m i * q)
    (independent : LinearIndependent Rat
      (fun row : Fin (n + 2) =>
        LllReductionState62.rationalize (rowBasis scale q t u row))) :
    let source := rowBasis scale q t u
    let result := LllCompleteReduction62.reduceIndependent source independent
    LllReducedPrefix62.IsReduced result.state ∧
      BiasedFlatEmbedding62.flattenLinear (fun i => -(bias i * scale), -d, q) ∈
        IntegerLatticeRowOperations.lattice result.state.basis ∧
      LllPolynomialWork62.cost source independent (entryHeight scale q t u) ≤
        LllPolynomialWork62.polynomialBound
          (LllPolynomialWork62.inputSize (n + 2) (n + 2)
            (entryHeight scale q t u)) := by
  exact BiasedLllCost62.reduced_member_and_polynomial_work scale q d m t u bias
    equations independent (entryHeight scale q t u) (entry_height_valid scale q t u)

end Cryptopals.BiasedLllHeight62
