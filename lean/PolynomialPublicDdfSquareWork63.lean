import PolynomialPublicDdfSquareSteps63
import PolynomialDdfSchoolbookBudget63
import PolynomialDdfSquareDivisionBitBudget63

set_option autoImplicit false
set_option Elab.async false

/-! Word-bit and list-cell work inside the public DDF's repeated modular
squarings. It charges the schoolbook square and its Euclidean remainder. -/
namespace Cryptopals.PolynomialPublicDdfSquareWork63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordFactorization GF128WordFullFactorization
open PolynomialPublicDdfSquareSteps63

abbrev Word := GF128Bit.Word

def squareBitCellWork (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (value : List Word) : Nat :=
  PolynomialDdfSchoolbookBudget63.schoolbookBits value +
    PolynomialDdfSquareDivisionBitBudget63.squareDivisionBits
      modulus nonempty value +
    PolynomialDdfSchoolbookBudget63.schoolbookCells value +
    DdfCachedSquareWork63.squareCells modulus value nonempty

def squareBitCellCap (width : Nat) : Nat :=
  PolynomialDdfSchoolbookBudget63.schoolbookBitCap width +
    PolynomialDdfSquareDivisionBitBudget63.squareDivisionBitCap width +
    PolynomialDdfSchoolbookBudget63.schoolbookCellCap width +
    DdfCachedSquareWork63.squareCellCap width

theorem square_bit_cell_work_le_cap (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (width : Nat)
    (modulusBound : modulus.length ≤ width)
    (valueBound : value.length ≤ width) :
    squareBitCellWork modulus nonempty value ≤ squareBitCellCap width := by
  have sbBits := PolynomialDdfSchoolbookBudget63.schoolbook_bits_le_cap
    value width valueBound
  have divBits :=
    PolynomialDdfSquareDivisionBitBudget63.square_division_bits_le_cap
      modulus value nonempty width modulusBound valueBound
  have sbCells := PolynomialDdfSchoolbookBudget63.schoolbook_cells_le_cap
    value width valueBound
  have divCells := DdfCachedSquareWork63.square_cells_le_cap
    modulus value nonempty width modulusBound valueBound
  unfold squareBitCellWork squareBitCellCap
  omega

theorem square_iter_bit_cell_work_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (steps width : Nat)
    (modulusBound : modulus.length ≤ width)
    (valueBound : value.length ≤ width) :
    PolynomialDdfSchoolbookBudget63.squareIterWork
        (squareBitCellWork modulus nonempty) modulus nonempty steps value ≤
      steps * squareBitCellCap width := by
  induction steps with
  | zero => simp [PolynomialDdfSchoolbookBudget63.squareIterWork]
  | succ steps ih =>
      have intermediate :
          (squareModIter modulus nonempty steps value).length ≤ width := by
        cases steps with
        | zero => simpa only [squareModIter] using valueBound
        | succ earlier =>
            have reduced := GF128WordTraceLength63.squareModWords_length_lt
              modulus (squareModIter modulus nonempty earlier value) nonempty
            have trimmed := GF128WordTraceLength63.trimWords_length_le modulus
            change (squareModWords modulus
              (squareModIter modulus nonempty earlier value)
              nonempty).length ≤ width
            omega
      have current := square_bit_cell_work_le_cap modulus
        (squareModIter modulus nonempty steps value) nonempty width
        modulusBound intermediate
      simp only [PolynomialDdfSchoolbookBudget63.squareIterWork,
        Nat.succ_mul]
      omega

theorem ddf_step_current_canonical (state : DDFState) :
    trimWords (ddfStep state).current = (ddfStep state).current := by
  change trimWords (afterBucketWords state.current state.currentNonempty
      state.degree) =
    afterBucketWords state.current state.currentNonempty state.degree
  exact (divideWords_canonical state.current
    (degreeBucketWords state.current state.currentNonempty state.degree)
    (degreeBucketWords_nonempty state.current state.currentNonempty
      state.degree)).1

theorem ddf_step_current_length_le (state : DDFState)
    (canonical : trimWords state.current = state.current) :
    (ddfStep state).current.length ≤ state.current.length := by
  have nextCanonical := ddf_step_current_canonical state
  have nextLength := canonical_length_eq_degree_add_one
    (ddfStep state).current (ddfStep state).currentNonempty
  rw [nextCanonical] at nextLength
  have currentLength := canonical_length_eq_degree_add_one
    state.current state.currentNonempty
  rw [canonical] at currentLength
  have divides : denote (ddfStep state).current ∣ denote state.current := by
    refine ⟨denote (ddfBucket state), ?_⟩
    simpa only [mul_comm] using (ddfStep_reconstruction state).symm
  have degreeBound := Polynomial.natDegree_le_of_dvd divides
    state.currentMonic.ne_zero
  omega

def runSquareBitCellWork : Nat → DDFState → Nat
  | 0, _ => 0
  | rounds + 1, state =>
      3 * (PolynomialDdfSchoolbookBudget63.squareIterWork
        (squareBitCellWork state.current state.currentNonempty)
        state.current state.currentNonempty (128 * state.degree) [0, 1]) +
        runSquareBitCellWork rounds (ddfStep state)

theorem run_square_bit_cell_work_le_steps (rounds : Nat)
    (state : DDFState) (width : Nat)
    (canonical : trimWords state.current = state.current)
    (currentBound : state.current.length ≤ width)
    (atLeastTwo : 2 ≤ width) :
    runSquareBitCellWork rounds state ≤
      (ddfEdfRunWithSquareSteps rounds state).squareSteps *
        squareBitCellCap width := by
  induction rounds generalizing state with
  | zero => simp [runSquareBitCellWork, ddfEdfRunWithSquareSteps]
  | succ rounds ih =>
      have initialLength : ([0, 1] : List Word).length ≤ width := by
        simpa using atLeastTwo
      have roundBound := square_iter_bit_cell_work_le state.current
        ([0, 1] : List Word) state.currentNonempty
        (128 * state.degree) width currentBound initialLength
      have nextCanonical := ddf_step_current_canonical state
      have nextLength := ddf_step_current_length_le state canonical
      have nextBound := ih (ddfStep state) nextCanonical
        (nextLength.trans currentBound)
      change 3 * (PolynomialDdfSchoolbookBudget63.squareIterWork
          (squareBitCellWork state.current state.currentNonempty)
          state.current state.currentNonempty (128 * state.degree) [0, 1]) +
          runSquareBitCellWork rounds (ddfStep state) ≤
        (3 * (128 * state.degree) +
          (ddfEdfRunWithSquareSteps rounds (ddfStep state)).squareSteps) *
          squareBitCellCap width
      calc
        _ ≤ 3 * ((128 * state.degree) * squareBitCellCap width) +
            (ddfEdfRunWithSquareSteps rounds (ddfStep state)).squareSteps *
              squareBitCellCap width :=
          Nat.add_le_add (Nat.mul_le_mul_left 3 roundBound) nextBound
        _ = _ := by ring

def layerSquareBitCellWork :
    (entries : List SquareFreeSource63.Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      runSquareBitCellWork (entry.1.length - 1)
        (stateFor entry (good entry List.mem_cons_self)) +
      layerSquareBitCellWork rest (fun later member =>
        good later (List.mem_cons_of_mem entry member))

theorem layer_square_bit_cell_work_le_steps
    (entries : List SquareFreeSource63.Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (width : Nat) (atLeastTwo : 2 ≤ width)
    (allWidth : ∀ entry ∈ entries, entry.1.length ≤ width) :
    layerSquareBitCellWork entries good ≤
      layerSquareSteps entries good * squareBitCellCap width := by
  induction entries with
  | nil => simp [layerSquareBitCellWork, layerSquareSteps]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem entry member)
      have currentCanonical : trimWords (stateFor entry first).current =
          (stateFor entry first).current := first.2.1
      have currentBound : (stateFor entry first).current.length ≤ width :=
        allWidth entry List.mem_cons_self
      have head := run_square_bit_cell_work_le_steps
        (entry.1.length - 1) (stateFor entry first) width
        currentCanonical currentBound atLeastTwo
      have tail := ih later
        (fun e member => allWidth e (List.mem_cons_of_mem entry member))
      simp only [layerSquareBitCellWork, layerSquareSteps]
      calc
        _ ≤ (ddfEdfRunWithSquareSteps (entry.1.length - 1)
              (stateFor entry first)).squareSteps * squareBitCellCap width +
            layerSquareSteps rest later * squareBitCellCap width :=
          Nat.add_le_add head tail
        _ = _ := by ring

theorem member_length_le_weight_add_one
    (entries : List SquareFreeSource63.Entry) :
    ∀ (_good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (entry : SquareFreeSource63.Entry), entry ∈ entries →
        entry.1.length ≤ SquareFreeDegreeBudget63.weight entries + 1 := by
  induction entries with
  | nil => intro _ _ member; cases member
  | cons head rest ih =>
      intro good entry member
      rcases List.mem_cons.mp member with same | later
      · subst entry
        exact PolynomialDdfSquareCellBudget63.layer_length_le_weight_add_one
          head rest (good head List.mem_cons_self)
      · have tailGood : ∀ e ∈ rest, SquareFreeSource63.Good e :=
          fun e occurs => good e (List.mem_cons_of_mem head occurs)
        have tailBound := ih tailGood entry later
        simp only [SquareFreeDegreeBudget63.weight]
        omega

def checkedSquareBitCellWork (input : SquareFreeSource63.Input) : Nat :=
  layerSquareBitCellWork (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)

theorem checked_square_bit_cell_work_le_degree
    (input : SquareFreeSource63.Input) :
    checkedSquareBitCellWork input ≤
      (384 * ((denote input.value).natDegree *
          (denote input.value).natDegree +
        (denote input.value).natDegree)) *
        squareBitCellCap ((denote input.value).natDegree + 2) := by
  let entries := PolynomialDdfCheckedLayerBudget63.Layers input
  let degree := (denote input.value).natDegree
  have width : ∀ entry ∈ entries, entry.1.length ≤ degree + 2 := by
    intro entry member
    have bound := member_length_le_weight_add_one entries
      (PolynomialDdfCheckedLayerBudget63.traced_good input) entry member
    rw [PolynomialDdfCheckedLayerBudget63.traced_weight_eq_degree] at bound
    omega
  have first := layer_square_bit_cell_work_le_steps entries
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
    (degree + 2) (by omega) width
  have count := checked_layers_square_steps_le_degree input
  exact first.trans (Nat.mul_le_mul_right _ count)

def factorWordsSquareBitCellWork (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  checkedSquareBitCellWork
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)

theorem factor_words_square_bit_cell_work_le_degree
    (value : List Word) (nonempty : trimWords value ≠ []) :
    factorWordsSquareBitCellWork value nonempty ≤
      (384 * ((denote value).natDegree * (denote value).natDegree +
        (denote value).natDegree)) *
        squareBitCellCap ((denote value).natDegree + 2) := by
  have bound := checked_square_bit_cell_work_le_degree
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)
  rw [PolynomialEdfPublicFactorWords63.normalized_degree_eq value nonempty]
    at bound
  exact bound

end Cryptopals.PolynomialPublicDdfSquareWork63
