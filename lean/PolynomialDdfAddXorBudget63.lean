import PolynomialDdfSchoolbookBudget63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Source-shaped coefficient XOR counts for the DDF bucket's addition of
X and for schoolbook multiplication within each cached square. Division
remainder/quotient XORs are separate obligations. -/
namespace Cryptopals.PolynomialDdfAddXorBudget63

open GF128WordPolynomial GF128WordDivision
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfSourceCallBudget63
open PolynomialDdfSchoolbookBudget63 GF128WordSchoolbookWork63

abbrev Word := GF128Bit.Word

structure AddWork where
  result : List Word
  cells : Nat
  xors : Nat

def addWordsWithWork : List Word → List Word → AddWork
  | [], right => ⟨right, 0, 0⟩
  | left, [] => ⟨left, 0, 0⟩
  | x :: xs, y :: ys =>
      let later := addWordsWithWork xs ys
      ⟨(x ^^^ y) :: later.result, 2 + later.cells, 1 + later.xors⟩

theorem add_words_work_result (left right : List Word) :
    (addWordsWithWork left right).result = addWords left right := by
  induction left generalizing right with
  | nil => rfl
  | cons x rest ih =>
      cases right with
      | nil => rfl
      | cons y tail =>
          simp only [addWordsWithWork, addWords, ih]

theorem add_words_xors_le_right (left right : List Word) :
    (addWordsWithWork left right).xors ≤ right.length := by
  induction left generalizing right with
  | nil => simp [addWordsWithWork]
  | cons x rest ih =>
      cases right with
      | nil => simp [addWordsWithWork]
      | cons y tail =>
          have later := ih tail
          simp only [addWordsWithWork, List.length_cons]
          omega

theorem add_words_cells_le_right (left right : List Word) :
    (addWordsWithWork left right).cells ≤ 2 * right.length := by
  induction left generalizing right with
  | nil => simp [addWordsWithWork]
  | cons x rest ih =>
      cases right with
      | nil => simp [addWordsWithWork]
      | cons y tail =>
          have later := ih tail
          simp only [addWordsWithWork, List.length_cons]
          omega

def bucketAddCells (state : State) : Nat :=
  (addWordsWithWork
    (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached) [0, 1]).cells

def bucketAddXors (state : State) : Nat :=
  (addWordsWithWork
    (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached) [0, 1]).xors

theorem bucket_add_result (state : State) :
    (addWordsWithWork
      (DdfCachedArithmetic63.advance state.algebra.current
        state.algebra.currentNonempty state.cached) [0, 1]).result =
      addWords (DdfCachedArithmetic63.advance state.algebra.current
        state.algebra.currentNonempty state.cached) [0, 1] :=
  add_words_work_result _ _

theorem bucket_add_cells_le (state : State) : bucketAddCells state ≤ 4 := by
  simpa only [bucketAddCells, List.length_cons, List.length_nil] using
    add_words_cells_le_right
      (DdfCachedArithmetic63.advance state.algebra.current
        state.algebra.currentNonempty state.cached) [0, 1]

theorem bucket_add_xors_le (state : State) : bucketAddXors state ≤ 2 := by
  simpa only [bucketAddXors, List.length_cons, List.length_nil] using
    add_words_xors_le_right
      (DdfCachedArithmetic63.advance state.algebra.current
        state.algebra.currentNonempty state.cached) [0, 1]

def sourceRoundAddWork (cost : State → Nat) (state : State) : Nat :=
  if layer state = [1] then 3 * cost state else 7 * cost state

theorem source_round_add_work_le (cost : State → Nat) (state : State)
    (cap : Nat) (costBound : cost state ≤ cap) :
    sourceRoundAddWork cost state ≤ 7 * cap := by
  unfold sourceRoundAddWork
  split_ifs
  · omega
  · exact Nat.mul_le_mul_left 7 costBound

def sourceLoopAddWork (cost : State → Nat) (state : State) : Nat := by
  if active : Running state then
    exact sourceRoundAddWork cost state + sourceLoopAddWork cost (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem source_loop_add_work_le (cost : State → Nat) (state : State)
    (cap : Nat) (costBound : ∀ s, cost s ≤ cap) :
    sourceLoopAddWork cost state ≤ (loop state).rounds * (7 * cap) := by
  rw [sourceLoopAddWork, loop]
  split
  · rename_i active
    have later := source_loop_add_work_le cost (step state) cap costBound
    have current := source_round_add_work_le cost state cap (costBound state)
    change sourceRoundAddWork cost state + sourceLoopAddWork cost (step state) ≤
      ((loop (step state)).rounds + 1) * (7 * cap)
    rw [Nat.add_mul]
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def sourceAddWorkSum (cost : State → Nat) : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      sourceLoopAddWork cost (stateFor entry (good entry List.mem_cons_self)) +
        sourceAddWorkSum cost rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem source_add_work_sum_le_round_sum (cost : State → Nat)
    (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (cap : Nat),
      (∀ s, cost s ≤ cap) →
      sourceAddWorkSum cost entries good ≤ roundSum entries good * (7 * cap) := by
  induction entries with
  | nil =>
      intro good cap costBound
      simp [sourceAddWorkSum, roundSum]
  | cons entry rest ih =>
      intro good cap costBound
      let first := good entry List.mem_cons_self
      let laterGood : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have current := source_loop_add_work_le cost (stateFor entry first) cap costBound
      have later := ih laterGood cap costBound
      simp only [sourceAddWorkSum, roundSum]
      rw [Nat.add_mul]
      omega

def totalBucketAddCells (input : SquareFreeSource63.Input) : Nat :=
  sourceAddWorkSum bucketAddCells (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

def totalBucketAddXors (input : SquareFreeSource63.Input) : Nat :=
  sourceAddWorkSum bucketAddXors (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_bucket_add_cells_le_degree (input : SquareFreeSource63.Input) :
    totalBucketAddCells input ≤ (denote input.value).natDegree * (7 * 4) := by
  have work := source_add_work_sum_le_round_sum bucketAddCells
    (SquareFreeSource63.run input).entries (SquareFreeSource63.run_good input)
    4 bucket_add_cells_le
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right (7 * 4) rounds
  simpa only [totalBucketAddCells, totalRounds] using work.trans scaled

theorem total_bucket_add_xors_le_degree (input : SquareFreeSource63.Input) :
    totalBucketAddXors input ≤ (denote input.value).natDegree * (7 * 2) := by
  have work := source_add_work_sum_le_round_sum bucketAddXors
    (SquareFreeSource63.run input).entries (SquareFreeSource63.run_good input)
    2 bucket_add_xors_le
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right (7 * 2) rounds
  simpa only [totalBucketAddXors, totalRounds] using work.trans scaled

def schoolbookXors (value : List Word) : Nat :=
  (schoolbookWithWork value value).coefficientXors

theorem schoolbook_xors_le_cap (value : List Word) (width : Nat)
    (valueBound : value.length ≤ width) :
    schoolbookXors value ≤ width * width := by
  have source := schoolbook_work_coefficient_xor_le value value
  have scaled := Nat.mul_le_mul valueBound valueBound
  exact source.trans (by simpa only [schoolbookXors] using scaled)

def totalSchoolbookXors (input : SquareFreeSource63.Input) : Nat :=
  sourceWorkSum schoolbookXors (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_schoolbook_xors_le_degree (input : SquareFreeSource63.Input) :
    totalSchoolbookXors input ≤ (denote input.value).natDegree *
      (8 * (128 * (((denote input.value).natDegree + 1) *
        ((denote input.value).natDegree + 1)))) := by
  have work := source_work_sum_le_round_sum schoolbookXors
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (((denote input.value).natDegree + 1) *
      ((denote input.value).natDegree + 1))
    (by rw [SquareFreeDegreeBudget63.run_weight])
    (fun v bound => schoolbook_xors_le_cap v _ bound)
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (8 * (128 * (((denote input.value).natDegree + 1) *
      ((denote input.value).natDegree + 1)))) rounds
  simpa only [totalSchoolbookXors, totalRounds] using work.trans scaled

def totalKnownXorBits (input : SquareFreeSource63.Input) : Nat :=
  128 * (totalBucketAddXors input + totalSchoolbookXors input)

theorem total_known_xor_bits_le_degree (input : SquareFreeSource63.Input) :
    totalKnownXorBits input ≤ (denote input.value).natDegree *
      (128 * ((7 * 2) +
        8 * (128 * (((denote input.value).natDegree + 1) *
          ((denote input.value).natDegree + 1))))) := by
  have add := total_bucket_add_xors_le_degree input
  have schoolbook := total_schoolbook_xors_le_degree input
  have both := Nat.add_le_add add schoolbook
  have scaled := Nat.mul_le_mul_left 128 both
  unfold totalKnownXorBits
  calc
    _ ≤ 128 * ((denote input.value).natDegree * (7 * 2) +
      (denote input.value).natDegree *
        (8 * (128 * (((denote input.value).natDegree + 1) *
          ((denote input.value).natDegree + 1))))) := scaled
    _ = _ := by ring

end Cryptopals.PolynomialDdfAddXorBudget63
