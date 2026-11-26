import PolynomialDdfDegreeBudget63
import DdfCachedSquareWork63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Aggregate the canonical cached Frobenius cell charge across the actual
square-free layers. The multiplicity-weighted degree of the Yun output pays
for every layer's DDF rounds, even when the input is not square-free. -/
namespace Cryptopals.PolynomialDdfSquareCellBudget63

open GF128WordPolynomial GF128WordDivision
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedSquareWork63

def squareCellSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      loopSquareCells (stateFor entry (good entry List.mem_cons_self)) +
        squareCellSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem layer_length_le_weight_add_one (entry : Layer) (rest : List Layer)
    (good : SquareFreeSource63.Good entry) :
    entry.1.length ≤ SquareFreeDegreeBudget63.weight (entry :: rest) + 1 := by
  have positive : 1 ≤ entry.2 := good.2.2.2.2
  have weighted : entry.1.length - 1 ≤ entry.2 * (entry.1.length - 1) := by
    simpa only [one_mul] using Nat.mul_le_mul_right (entry.1.length - 1) positive
  have shape := SquareFreeDegreeBudget63.entry_length entry good
  simp only [SquareFreeDegreeBudget63.weight]
  omega

theorem square_cell_sum_le_round_sum (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      squareCellSum entries good ≤ roundSum entries good *
        (128 * squareCellCap width) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [squareCellSum, roundSum]
  | cons entry rest ih =>
      intro good width weightBound
      let first := good entry List.mem_cons_self
      let laterGood : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have restBound : SquareFreeDegreeBudget63.weight rest + 1 ≤ width := by
        have smaller : SquareFreeDegreeBudget63.weight rest ≤
            SquareFreeDegreeBudget63.weight (entry :: rest) := by
          simp only [SquareFreeDegreeBudget63.weight]
          omega
        omega
      have firstWidth : entry.1.length ≤ width :=
        (layer_length_le_weight_add_one entry rest first).trans weightBound
      have cache : CacheWidth (stateFor entry first) := by
        unfold stateFor
        exact initial_cache_width entry.1
          (trimWords_nonempty_of_denote_nonzero _ first.1.ne_zero)
          first.1 first.2.2.1 first.2.1
      have currentWidth : (stateFor entry first).algebra.current.length ≤ width := by
        change entry.1.length ≤ width
        exact firstWidth
      have current := loop_square_cells_le (stateFor entry first) cache
        width currentWidth
      have later := ih laterGood width restBound
      simp only [squareCellSum, roundSum]
      rw [Nat.add_mul]
      omega

def totalSquareCells (input : SquareFreeSource63.Input) : Nat :=
  squareCellSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_square_cells_le_degree (input : SquareFreeSource63.Input) :
    totalSquareCells input ≤ (denote input.value).natDegree *
      (128 * squareCellCap ((denote input.value).natDegree + 1)) := by
  have work := square_cell_sum_le_round_sum
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (128 * squareCellCap ((denote input.value).natDegree + 1)) rounds
  simpa only [totalSquareCells, totalRounds] using work.trans scaled

end Cryptopals.PolynomialDdfSquareCellBudget63
