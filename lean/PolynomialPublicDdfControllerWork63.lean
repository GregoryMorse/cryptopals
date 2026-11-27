import PolynomialPublicDdfAdditionWork63

set_option autoImplicit false
set_option Elab.async false

/-! Source-shaped list-cell work of the outer DDF controller: one branch
decision and the append of the EDF bucket leaves in each round. -/
namespace Cryptopals.PolynomialPublicDdfControllerWork63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordEDF GF128WordFactorization GF128WordFullFactorization
open PolynomialPublicDdfSquareSteps63 PolynomialPublicDdfBucketWork63
open PolynomialPublicDdfAdditionWork63
open PolynomialPublicDdfSquareWork63

abbrev Word := GF128Bit.Word

theorem edf_run_length_le_degree (fuel : Nat) (state : EDFBucket) :
    (edfRun fuel state).length ≤ (denote state.value).natDegree := by
  induction fuel generalizing state with
  | zero =>
      simp only [edfRun, List.length_singleton]
      have positive := state.positiveDegree
      omega
  | succ fuel ih =>
      unfold edfRun
      split
      · simp only [List.length_singleton]
        have positive := state.positiveDegree
        omega
      · rename_i power bit found
        let proper := (firstProperTraceSplit_sound state.value state.nonempty
          state.degree power bit found).2
        let children := state.traceChildren power bit proper
        have valid := state.traceChildren_spec power bit proper
        have leftNonzero : denote children.1.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.1.nonempty
        have rightNonzero : denote children.2.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.2.nonempty
        have degreeSum : (denote state.value).natDegree =
            (denote children.1.value).natDegree +
              (denote children.2.value).natDegree := by
          rw [← valid.2.1]
          exact Polynomial.natDegree_mul leftNonzero rightNonzero
        have leftBound := ih children.1
        have rightBound := ih children.2
        simpa only [List.length_append, degreeSum] using
          Nat.add_le_add leftBound rightBound

theorem edf_bucket_run_length_le (state : DDFState)
    (canonical : trimWords state.current = state.current) :
    (edfBucketRun state).length ≤ state.current.length := by
  unfold edfBucketRun
  split
  · rename_i positive
    have leaves := edf_run_length_le_degree
      ((trimWords (fromDDFBucket state (by
        have length := ddfBucket_length_eq_degree_add_one state
        omega)).value).length - 1)
      (fromDDFBucket state (by
        have length := ddfBucket_length_eq_degree_add_one state
        omega))
    have bucketLength := ddfBucket_length_eq_degree_add_one state
    have bound := ddf_bucket_length_le_current state canonical
    dsimp [fromDDFBucket] at leaves ⊢
    omega
  · simp

def roundControllerCells (state : DDFState) : Nat :=
  1 + (edfBucketRun state).length

theorem round_controller_cells_le (state : DDFState)
    (canonical : trimWords state.current = state.current)
    (width : Nat) (currentBound : state.current.length ≤ width) :
    roundControllerCells state ≤ width + 1 := by
  have leaves := edf_bucket_run_length_le state canonical
  unfold roundControllerCells
  omega

def runControllerCells : Nat → DDFState → Nat
  | 0, _ => 0
  | rounds + 1, state =>
      roundControllerCells state + runControllerCells rounds (ddfStep state)

theorem run_controller_cells_le (rounds : Nat) (state : DDFState)
    (width : Nat) (canonical : trimWords state.current = state.current)
    (currentBound : state.current.length ≤ width) :
    runControllerCells rounds state ≤ rounds * (width + 1) := by
  induction rounds generalizing state with
  | zero => simp [runControllerCells]
  | succ rounds ih =>
      have head := round_controller_cells_le state canonical width currentBound
      have nextCanonical := ddf_step_current_canonical state
      have nextLength := ddf_step_current_length_le state canonical
      have tail := ih (ddfStep state) nextCanonical
        (nextLength.trans currentBound)
      simp only [runControllerCells, Nat.succ_mul]
      omega

def layerControllerCells :
    (entries : List SquareFreeSource63.Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      runControllerCells (entry.1.length - 1)
        (stateFor entry (good entry List.mem_cons_self)) +
      layerControllerCells rest (fun later member =>
        good later (List.mem_cons_of_mem entry member))

theorem layer_controller_cells_le (entries : List SquareFreeSource63.Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (width : Nat)
    (allWidth : ∀ entry ∈ entries, entry.1.length ≤ width) :
    layerControllerCells entries good ≤
      degreeSum entries * (width + 1) := by
  induction entries with
  | nil => simp [layerControllerCells, degreeSum]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem entry member)
      have currentCanonical : trimWords (stateFor entry first).current =
          (stateFor entry first).current := first.2.1
      have currentBound : (stateFor entry first).current.length ≤ width :=
        allWidth entry List.mem_cons_self
      have head := run_controller_cells_le
        (entry.1.length - 1) (stateFor entry first) width
        currentCanonical currentBound
      have tail := ih later
        (fun e member => allWidth e (List.mem_cons_of_mem entry member))
      simp only [layerControllerCells, degreeSum, Nat.add_mul]
      exact Nat.add_le_add head tail

def checkedControllerCells (input : SquareFreeSource63.Input) : Nat :=
  layerControllerCells (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)

theorem checked_controller_cells_le_degree
    (input : SquareFreeSource63.Input) :
    checkedControllerCells input ≤
      (denote input.value).natDegree *
        ((denote input.value).natDegree + 3) := by
  let entries := PolynomialDdfCheckedLayerBudget63.Layers input
  let degree := (denote input.value).natDegree
  have width : ∀ entry ∈ entries, entry.1.length ≤ degree + 2 := by
    intro entry member
    have bound := member_length_le_weight_add_one entries
      (PolynomialDdfCheckedLayerBudget63.traced_good input) entry member
    rw [PolynomialDdfCheckedLayerBudget63.traced_weight_eq_degree] at bound
    omega
  have first := layer_controller_cells_le entries
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
    (degree + 2) width
  have rounds := degree_sum_le_weight entries
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
  rw [PolynomialDdfCheckedLayerBudget63.traced_weight_eq_degree] at rounds
  exact first.trans (Nat.mul_le_mul_right _ rounds)

def factorWordsControllerCells (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  checkedControllerCells
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)

theorem factor_words_controller_cells_le_degree (value : List Word)
    (nonempty : trimWords value ≠ []) :
    factorWordsControllerCells value nonempty ≤
      (denote value).natDegree * ((denote value).natDegree + 3) := by
  have bound := checked_controller_cells_le_degree
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)
  rw [PolynomialEdfPublicFactorWords63.normalized_degree_eq value nonempty]
    at bound
  exact bound

def publicDdfChargedCap (degree : Nat) : Nat :=
  publicDdfCoreBitCellCap degree + degree * (degree + 3)

def publicDdfChargedWork (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  publicDdfCoreBitCellWork value nonempty +
    factorWordsControllerCells value nonempty

theorem public_ddf_charged_work_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    publicDdfChargedWork value nonempty ≤
      publicDdfChargedCap (denote value).natDegree := by
  unfold publicDdfChargedWork publicDdfChargedCap
  exact Nat.add_le_add
    (public_ddf_core_bit_cell_work_le value nonempty)
    (factor_words_controller_cells_le_degree value nonempty)

structure PublicDdfChargedWork where
  leaves : List (EDFBucket × Nat)
  chargedUnits : Nat

def factorWordsWithPublicDdfChargedWork (value : List Word)
    (nonempty : trimWords value ≠ []) : PublicDdfChargedWork :=
  ⟨(factorWordsWithPublicDdfCoreWork value nonempty).leaves,
    publicDdfChargedWork value nonempty⟩

theorem factor_words_with_public_ddf_charged_work_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithPublicDdfChargedWork value nonempty).leaves =
      factorWords value nonempty :=
  factor_words_with_public_ddf_core_work_result value nonempty

theorem factor_words_with_public_ddf_charged_work_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithPublicDdfChargedWork value nonempty).chargedUnits ≤
      publicDdfChargedCap (denote value).natDegree :=
  public_ddf_charged_work_le value nonempty

end Cryptopals.PolynomialPublicDdfControllerWork63
