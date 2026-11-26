import PolynomialDdfSourceCallBudget63
import GF128WordSchoolbookBitWork63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Charge the schoolbook polynomial multiplication inside each cached DDF
modular square, including coefficient-list visits and fixed-width field bits.
The source-call model supplies four advances for a unit round and eight for
a nonunit round. -/
namespace Cryptopals.PolynomialDdfSchoolbookBudget63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfSourceCallBudget63
open GF128WordSchoolbookWork63 GF128WordSchoolbookBitWork63

abbrev Word := GF128Bit.Word

def schoolbookCells (value : List Word) : Nat :=
  (schoolbookWithWork value value).cells

def schoolbookBits (value : List Word) : Nat :=
  (schoolbookWithBitWork value value).bitCharge

theorem schoolbook_cells_result (value : List Word) :
    (schoolbookWithWork value value).result = schoolbookMultiply value value :=
  schoolbook_work_result value value

theorem schoolbook_bits_result (value : List Word) :
    (schoolbookWithBitWork value value).result = schoolbookMultiply value value :=
  schoolbook_bit_result value value

def schoolbookCellCap (width : Nat) : Nat :=
  4 * width + width + width * width + (width * width) * (2 * width)

def schoolbookBitCap (width : Nat) : Nat :=
  width * width * (770 * 128)

theorem schoolbook_cells_le_cap (value : List Word) (width : Nat)
    (valueBound : value.length ≤ width) :
    schoolbookCells value ≤ schoolbookCellCap width := by
  have source := schoolbook_work_cells_le value value
  have widthBound : value.length + value.length - 1 ≤ 2 * width := by omega
  have squareBound := Nat.mul_le_mul valueBound valueBound
  have outer := Nat.mul_le_mul squareBound widthBound
  have first := Nat.mul_le_mul_left 2 widthBound
  unfold schoolbookCells schoolbookCellCap
  omega

theorem schoolbook_bits_le_cap (value : List Word) (width : Nat)
    (valueBound : value.length ≤ width) :
    schoolbookBits value ≤ schoolbookBitCap width := by
  have source := schoolbook_bit_charge_le_lengths value value
  have squareBound := Nat.mul_le_mul valueBound valueBound
  have outer := Nat.mul_le_mul_right (770 * 128) squareBound
  exact source.trans (by simpa only [schoolbookBits, schoolbookBitCap] using outer)

def squareIterWork (cost : List Word → Nat) (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) : Nat → List Word → Nat
  | 0, _ => 0
  | steps + 1, value =>
      squareIterWork cost modulus nonempty steps value +
        cost (squareModIter modulus nonempty steps value)

theorem square_iter_work_le (cost : List Word → Nat)
    (modulus value : List Word) (nonempty : trimWords modulus ≠ [])
    (steps width cap : Nat)
    (modulusBound : modulus.length ≤ width)
    (valueBound : value.length ≤ modulus.length)
    (costBound : ∀ v, v.length ≤ width → cost v ≤ cap) :
    squareIterWork cost modulus nonempty steps value ≤ steps * cap := by
  induction steps with
  | zero => simp [squareIterWork]
  | succ steps ih =>
      have intermediate := square_iter_length_le modulus value nonempty steps valueBound
      have one := costBound (squareModIter modulus nonempty steps value)
        (intermediate.trans modulusBound)
      simp only [squareIterWork, Nat.succ_mul]
      omega

def sourceRoundWork (cost : List Word → Nat) (state : State) : Nat :=
  let advanceWork := squareIterWork cost state.algebra.current
    state.algebra.currentNonempty 128 state.cached
  if layer state = [1] then 4 * advanceWork else 8 * advanceWork

theorem source_round_work_le (cost : List Word → Nat) (state : State)
    (cache : CacheWidth state) (width cap : Nat)
    (currentBound : state.algebra.current.length ≤ width)
    (costBound : ∀ v, v.length ≤ width → cost v ≤ cap) :
    sourceRoundWork cost state ≤ 8 * (128 * cap) := by
  let work := squareIterWork cost state.algebra.current
    state.algebra.currentNonempty 128 state.cached
  have iter : work ≤ 128 * cap := square_iter_work_le cost state.algebra.current state.cached
    state.algebra.currentNonempty 128 width cap currentBound
    (Nat.le_of_lt cache) costBound
  change (if layer state = [1] then 4 * work else 8 * work) ≤ 8 * (128 * cap)
  split_ifs
  · omega
  · exact Nat.mul_le_mul_left 8 iter

def sourceLoopWork (cost : List Word → Nat) (state : State) : Nat := by
  if active : Running state then
    exact sourceRoundWork cost state + sourceLoopWork cost (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem source_loop_work_le (cost : List Word → Nat) (state : State)
    (cache : CacheWidth state) (width cap : Nat)
    (currentBound : state.algebra.current.length ≤ width)
    (costBound : ∀ v, v.length ≤ width → cost v ≤ cap) :
    sourceLoopWork cost state ≤ (loop state).rounds * (8 * (128 * cap)) := by
  rw [sourceLoopWork, loop]
  split
  · rename_i active
    have nextWidth := step_cache_width state
    have nextBound := (step_current_length_le state).trans currentBound
    have later := source_loop_work_le cost (step state) nextWidth width cap
      nextBound costBound
    have current := source_round_work_le cost state cache width cap
      currentBound costBound
    change sourceRoundWork cost state + sourceLoopWork cost (step state) ≤
      ((loop (step state)).rounds + 1) * (8 * (128 * cap))
    rw [Nat.add_mul]
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def sourceWorkSum (cost : List Word → Nat) : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      sourceLoopWork cost (stateFor entry (good entry List.mem_cons_self)) +
        sourceWorkSum cost rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem source_work_sum_le_round_sum (cost : List Word → Nat)
    (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width cap : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      (∀ v, v.length ≤ width → cost v ≤ cap) →
      sourceWorkSum cost entries good ≤
        roundSum entries good * (8 * (128 * cap)) := by
  induction entries with
  | nil =>
      intro good width cap weightBound costBound
      simp [sourceWorkSum, roundSum]
  | cons entry rest ih =>
      intro good width cap weightBound costBound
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
        (PolynomialDdfSquareCellBudget63.layer_length_le_weight_add_one
          entry rest first).trans weightBound
      have cache : CacheWidth (stateFor entry first) := by
        unfold stateFor
        exact initial_cache_width entry.1
          (trimWords_nonempty_of_denote_nonzero _ first.1.ne_zero)
          first.1 first.2.2.1 first.2.1
      have currentWidth : (stateFor entry first).algebra.current.length ≤ width := by
        change entry.1.length ≤ width
        exact firstWidth
      have current := source_loop_work_le cost (stateFor entry first)
        cache width cap currentWidth costBound
      have later := ih laterGood width cap restBound costBound
      simp only [sourceWorkSum, roundSum]
      rw [Nat.add_mul]
      omega

def totalSchoolbookCells (input : SquareFreeSource63.Input) : Nat :=
  sourceWorkSum schoolbookCells (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

def totalSchoolbookBits (input : SquareFreeSource63.Input) : Nat :=
  sourceWorkSum schoolbookBits (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_schoolbook_cells_le_degree (input : SquareFreeSource63.Input) :
    totalSchoolbookCells input ≤ (denote input.value).natDegree *
      (8 * (128 * schoolbookCellCap ((denote input.value).natDegree + 1))) := by
  have work := source_work_sum_le_round_sum schoolbookCells
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (schoolbookCellCap ((denote input.value).natDegree + 1))
    (by rw [SquareFreeDegreeBudget63.run_weight])
    (fun v bound => schoolbook_cells_le_cap v _ bound)
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (8 * (128 * schoolbookCellCap ((denote input.value).natDegree + 1))) rounds
  simpa only [totalSchoolbookCells, totalRounds] using work.trans scaled

theorem total_schoolbook_bits_le_degree (input : SquareFreeSource63.Input) :
    totalSchoolbookBits input ≤ (denote input.value).natDegree *
      (8 * (128 * schoolbookBitCap ((denote input.value).natDegree + 1))) := by
  have work := source_work_sum_le_round_sum schoolbookBits
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (schoolbookBitCap ((denote input.value).natDegree + 1))
    (by rw [SquareFreeDegreeBudget63.run_weight])
    (fun v bound => schoolbook_bits_le_cap v _ bound)
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (8 * (128 * schoolbookBitCap ((denote input.value).natDegree + 1))) rounds
  simpa only [totalSchoolbookBits, totalRounds] using work.trans scaled

end Cryptopals.PolynomialDdfSchoolbookBudget63
