import RabinSquareCellWork63
import PolynomialCertificatePrimeWork63

set_option autoImplicit false

/-! Aggregate the source-shaped schoolbook and manual division list-cell
charges for Rabin's cached modular squarings over accepted factor entries. -/
namespace Cryptopals.PolynomialCertificateRabinSquareWork63

open PolynomialCertificateRabinWork63 PolynomialCertificatePrimeWork63
open RabinSquareCellWork63 PolynomialPostcondition63

abbrev Entry := SquareFreeSource63.Entry

theorem covered_square_cell_cap_mono (left right : Nat)
    (bound : left ≤ right) :
    coveredSquareCellCap left ≤ coveredSquareCellCap right := by
  have division : DdfCachedSquareWork63.squareCellCap left ≤
      DdfCachedSquareWork63.squareCellCap right := by
    unfold DdfCachedSquareWork63.squareCellCap
    gcongr
  have school := GF128WordSquareSchoolbookWork63.square_cell_cap_mono
    left right bound
  exact Nat.add_le_add division school

theorem factor_input_length_eq (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    (factorInput entry good).value.length = entry.1.length := by
  have degreeEq := factor_input_degree entry good
  have positive := factor_input_positive entry good
  unfold RabinSource63.degree at degreeEq positive
  omega

def factorSquareCells (entry : Entry)
    (good : SquareFreeSource63.Good entry) : Nat :=
  let input := factorInput entry good
  squareCellsRun (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))

theorem factor_square_cells_le_uniform (entry : Entry)
    (good : SquareFreeSource63.Good entry) (limit : Nat)
    (degreeBound : entry.1.length - 1 ≤ limit) :
    factorSquareCells entry good ≤
      (entry.1.length - 1) *
        (128 * coveredSquareCellCap (limit + 1)) := by
  let input := factorInput entry good
  have inputWidth := factor_input_length_eq entry good
  have degreeEq := factor_input_degree entry good
  have positive := factor_input_positive entry good
  have widthBound : input.value.length ≤ limit + 1 := by
    have p := positive
    have rawDegree := degreeEq
    unfold RabinSource63.degree at p
    unfold RabinSource63.degree at rawDegree
    change input.value.length - 1 = entry.1.length - 1 at rawDegree
    rw [inputWidth] at p
    omega
  have source := square_cells_run_le_input_rounds
    (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))
    (initial_cache_width input.value input.nonempty)
  have cap := covered_square_cell_cap_mono _ _ widthBound
  have scaled := Nat.mul_le_mul_left (RabinSource63.degree input)
    (Nat.mul_le_mul_left 128 cap)
  calc
    factorSquareCells entry good ≤
        RabinSource63.degree input *
          (128 * coveredSquareCellCap input.value.length) := source
    _ ≤ RabinSource63.degree input *
          (128 * coveredSquareCellCap (limit + 1)) := scaled
    _ = (entry.1.length - 1) *
          (128 * coveredSquareCellCap (limit + 1)) := by rw [degreeEq]

def factorSquareCellsSum : (entries : List Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      factorSquareCells entry (good entry List.mem_cons_self) +
        factorSquareCellsSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem factor_square_cells_sum_le_uniform (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (limit : Nat)
    (bound : ∀ entry ∈ entries, entry.1.length - 1 ≤ limit) :
    factorSquareCellsSum entries good ≤
      SquareFreeDegreeBudget63.weight entries *
        (128 * coveredSquareCellCap (limit + 1)) := by
  induction entries with
  | nil => simp [factorSquareCellsSum, SquareFreeDegreeBudget63.weight]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have laterBound : ∀ e ∈ rest, e.1.length - 1 ≤ limit :=
        fun e member => bound e (List.mem_cons_of_mem _ member)
      have head := factor_square_cells_le_uniform entry first limit
        (bound entry List.mem_cons_self)
      have tail := ih later laterBound
      have oneLe : 1 ≤ entry.2 := by
        have positive := first.2.2.2.2
        omega
      have weighted : entry.1.length - 1 ≤
          entry.2 * (entry.1.length - 1) := by
        calc
          _ = 1 * (entry.1.length - 1) := by simp
          _ ≤ entry.2 * (entry.1.length - 1) :=
            Nat.mul_le_mul_right _ oneLe
      have headWeighted : factorSquareCells entry first ≤
          (entry.2 * (entry.1.length - 1)) *
            (128 * coveredSquareCellCap (limit + 1)) :=
        head.trans (Nat.mul_le_mul_right _ weighted)
      simp only [factorSquareCellsSum, SquareFreeDegreeBudget63.weight]
      calc
        _ ≤ (entry.2 * (entry.1.length - 1)) *
              (128 * coveredSquareCellCap (limit + 1)) +
            SquareFreeDegreeBudget63.weight rest *
              (128 * coveredSquareCellCap (limit + 1)) :=
          Nat.add_le_add headWeighted tail
        _ = (entry.2 * (entry.1.length - 1) +
              SquareFreeDegreeBudget63.weight rest) *
                (128 * coveredSquareCellCap (limit + 1)) := by ring

theorem accepted_rabin_square_cells_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    factorSquareCellsSum entries (acceptedGood entries remaining accepted) ≤
      remaining * (128 * coveredSquareCellCap (remaining + 1)) := by
  let good := acceptedGood entries remaining accepted
  have weight := (budget_check_sound entries remaining accepted).2
  have bound : ∀ entry ∈ entries, entry.1.length - 1 ≤ remaining := by
    intro entry member
    have entryBound := member_degree_le_weight entries good entry member
    rw [weight] at entryBound
    exact entryBound
  have work := factor_square_cells_sum_le_uniform entries good remaining bound
  rw [weight] at work
  exact work

end Cryptopals.PolynomialCertificateRabinSquareWork63
