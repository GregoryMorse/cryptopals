import PolynomialDdfCheckedLayerBudget63
import PolynomialEdfPublicFactorEntry63
import PolynomialEdfPublicFactorWords63
import GF128WordFullFactorization

set_option autoImplicit false
set_option Elab.async false

/-! Source-shaped count of modular squarings in the public DDF loop.
Each round evaluates the degree bucket for its test, its EDF input, and
its successor quotient. Each bucket evaluation starts `128 * degree`
modular-squaring iterations from X. -/
namespace Cryptopals.PolynomialPublicDdfSquareSteps63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordFactorization GF128WordFullFactorization
open GF128WordSquareFree
open SquareFreeSource63

abbrev Entry := SquareFreeSource63.Entry

structure Work where
  leaves : List GF128WordEDF.EDFBucket
  squareSteps : Nat

def ddfEdfRunWithSquareSteps : Nat → DDFState → Work
  | 0, _ => ⟨[], 0⟩
  | rounds + 1, state =>
      let head := edfBucketRun state
      let tail := ddfEdfRunWithSquareSteps rounds (ddfStep state)
      ⟨head ++ tail.leaves, 3 * (128 * state.degree) + tail.squareSteps⟩

theorem ddf_edf_run_with_square_steps_result (rounds : Nat)
    (state : DDFState) :
    (ddfEdfRunWithSquareSteps rounds state).leaves =
      ddfEdfRun rounds state := by
  induction rounds generalizing state with
  | zero => rfl
  | succ rounds ih =>
      simp only [ddfEdfRunWithSquareSteps, ddfEdfRun]
      rw [ih]

theorem ddf_edf_run_square_steps_le (rounds : Nat)
    (state : DDFState) :
    (ddfEdfRunWithSquareSteps rounds state).squareSteps ≤
      384 * rounds * (state.degree + rounds) := by
  induction rounds generalizing state with
  | zero => simp [ddfEdfRunWithSquareSteps]
  | succ rounds ih =>
      have next := ih (ddfStep state)
      have nextDegree : (ddfStep state).degree = state.degree + 1 := rfl
      rw [nextDegree] at next
      change 3 * (128 * state.degree) +
          (ddfEdfRunWithSquareSteps rounds (ddfStep state)).squareSteps ≤
        384 * (rounds + 1) * (state.degree + (rounds + 1))
      nlinarith

def stateFor (entry : Entry) (good : SquareFreeSource63.Good entry) :
    DDFState :=
  ddfInitial entry.1
    (trimWords_nonempty_of_denote_nonzero entry.1 good.1.ne_zero)
    good.1 good.2.2.1

theorem layer_square_steps_le (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    (ddfEdfRunWithSquareSteps (entry.1.length - 1)
      (stateFor entry good)).squareSteps ≤
      384 * (entry.1.length - 1) * entry.1.length := by
  have bound := ddf_edf_run_square_steps_le (entry.1.length - 1)
    (stateFor entry good)
  have initialDegree : (stateFor entry good).degree = 1 := rfl
  rw [initialDegree] at bound
  have positive : 0 < entry.1.length := by
    have length := SquareFreeDegreeBudget63.entry_length entry good
    have degreePositive := good.2.2.2.1
    omega
  have addOne : 1 + (entry.1.length - 1) = entry.1.length := by omega
  rw [addOne] at bound
  exact bound

def degreeSum : List Entry → Nat
  | [] => 0
  | entry :: rest => (entry.1.length - 1) + degreeSum rest

def degreeSquareSum : List Entry → Nat
  | [] => 0
  | entry :: rest =>
      (entry.1.length - 1) * (entry.1.length - 1) + degreeSquareSum rest

theorem degree_sum_le_weight (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    degreeSum entries ≤ SquareFreeDegreeBudget63.weight entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      have first := good entry (List.mem_cons_self ..)
      have tail := ih (fun later member =>
        good later (List.mem_cons_of_mem entry member))
      have multiplier : entry.1.length - 1 ≤
          entry.2 * (entry.1.length - 1) := by
        simpa using Nat.mul_le_mul_right
          (entry.1.length - 1) first.2.2.2.2
      simp only [degreeSum, SquareFreeDegreeBudget63.weight]
      omega

theorem degree_square_sum_le_sum_square (entries : List Entry) :
    degreeSquareSum entries ≤ degreeSum entries * degreeSum entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [degreeSquareSum, degreeSum]
      nlinarith

def layerSquareSteps : (entries : List Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      (ddfEdfRunWithSquareSteps (entry.1.length - 1)
        (stateFor entry (good entry List.mem_cons_self))).squareSteps +
      layerSquareSteps rest (fun later member =>
        good later (List.mem_cons_of_mem entry member))

theorem layer_square_steps_le_sums (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    layerSquareSteps entries good ≤
      384 * (degreeSquareSum entries + degreeSum entries) := by
  induction entries with
  | nil => simp [layerSquareSteps, degreeSquareSum, degreeSum]
  | cons entry rest ih =>
      let first := good entry (List.mem_cons_self ..)
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem entry member)
      have head := layer_square_steps_le entry first
      have tail := ih later
      have length : 0 < entry.1.length := by
        have exactLength := SquareFreeDegreeBudget63.entry_length entry first
        omega
      have one : entry.1.length = (entry.1.length - 1) + 1 := by omega
      simp only [layerSquareSteps, degreeSquareSum, degreeSum]
      nlinarith [one]

theorem layer_square_steps_le_weight (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    layerSquareSteps entries good ≤
      384 * (SquareFreeDegreeBudget63.weight entries *
          SquareFreeDegreeBudget63.weight entries +
        SquareFreeDegreeBudget63.weight entries) := by
  have steps := layer_square_steps_le_sums entries good
  have squares := degree_square_sum_le_sum_square entries
  have degrees := degree_sum_le_weight entries good
  nlinarith

theorem checked_layers_square_steps_le_degree
    (input : SquareFreeSource63.Input) :
    layerSquareSteps (PolynomialDdfCheckedLayerBudget63.Layers input)
      (PolynomialDdfCheckedLayerBudget63.traced_good input) ≤
      384 * ((denote input.value).natDegree *
          (denote input.value).natDegree +
        (denote input.value).natDegree) := by
  have bound := layer_square_steps_le_weight
    (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
  rw [PolynomialDdfCheckedLayerBudget63.traced_weight_eq_degree] at bound
  exact bound

structure LayerWork where
  leaves : List (GF128WordEDF.EDFBucket × Nat)
  squareSteps : Nat

def certifiedLayersRunWithSquareSteps :
    (entries : List Entry) → ValidLayers entries →
    (∀ entry ∈ entries, Squarefree (denote entry.1)) → LayerWork
  | [], _, _ => ⟨[], 0⟩
  | entry :: rest, valid, squarefree =>
      let monic := (valid entry List.mem_cons_self).1
      let state := ddfInitial entry.1
        (trimWords_nonempty_of_denote_nonzero entry.1 monic.ne_zero)
        monic (squarefree entry List.mem_cons_self)
      let head := ddfEdfRunWithSquareSteps
        ((trimWords state.current).length - 1) state
      let tail := certifiedLayersRunWithSquareSteps rest
        (fun later member => valid later (List.mem_cons_of_mem entry member))
        (fun later member => squarefree later
          (List.mem_cons_of_mem entry member))
      ⟨head.leaves.map (fun leaf => (leaf, entry.2)) ++ tail.leaves,
        head.squareSteps + tail.squareSteps⟩

theorem certified_layers_run_with_square_steps_result
    (entries : List Entry) (valid : ValidLayers entries)
    (squarefree : ∀ entry ∈ entries, Squarefree (denote entry.1)) :
    (certifiedLayersRunWithSquareSteps entries valid squarefree).leaves =
      certifiedLayersRun entries valid squarefree := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [certifiedLayersRunWithSquareSteps, certifiedLayersRun]
      rw [ddf_edf_run_with_square_steps_result]
      congr 1
      exact ih _ _

theorem certified_layers_square_steps_eq
    (entries : List Entry) (valid : ValidLayers entries)
    (squarefree : ∀ entry ∈ entries, Squarefree (denote entry.1))
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (certifiedLayersRunWithSquareSteps entries valid squarefree).squareSteps =
      layerSquareSteps entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem entry member)
      have canonical := first.2.1
      have headState : ddfInitial entry.1
          (trimWords_nonempty_of_denote_nonzero entry.1
            (valid entry List.mem_cons_self).1.ne_zero)
          (valid entry List.mem_cons_self).1
          (squarefree entry List.mem_cons_self) = stateFor entry first := rfl
      have stateCurrent : (stateFor entry first).current = entry.1 := rfl
      simp only [certifiedLayersRunWithSquareSteps, layerSquareSteps]
      rw [headState, stateCurrent, canonical]
      congr 1
      exact ih _ _ later

def checkedLayerWork (input : SquareFreeSource63.Input) : LayerWork :=
  let entries := PolynomialDdfCheckedLayerBudget63.Layers input
  let certificate := squareFreeCheckedCertified_sound input.value
    input.nonempty input.monic entries
    (PolynomialSquareFreeRootTrace63.checked_eq_root_trace_entries input)
  certifiedLayersRunWithSquareSteps entries certificate.2.1 certificate.2.2

private theorem certified_layers_run_congr
    (left right : List Entry) (same : left = right)
    (leftValid : ValidLayers left) (rightValid : ValidLayers right)
    (leftSquarefree : ∀ entry ∈ left, Squarefree (denote entry.1))
    (rightSquarefree : ∀ entry ∈ right, Squarefree (denote entry.1)) :
    certifiedLayersRun left leftValid leftSquarefree =
      certifiedLayersRun right rightValid rightSquarefree := by
  cases same
  rfl

theorem checked_layer_work_result (input : SquareFreeSource63.Input) :
    (checkedLayerWork input).leaves =
      factorMonicWords input.value input.nonempty input.monic := by
  let certified := certifiedSquareFreeLayers input.value input.nonempty input.monic
  let quality := squareFreeCheckedCertified_sound input.value
    input.nonempty input.monic certified.1 certified.2
  have same := PolynomialEdfPublicFactorEntry63.certified_layers_eq_checked input
  change certified.1 = PolynomialDdfCheckedLayerBudget63.Layers input at same
  have publicResult : factorMonicWords input.value input.nonempty input.monic =
      certifiedLayersRun certified.1 quality.2.1 quality.2.2 := rfl
  rw [publicResult, checkedLayerWork,
    certified_layers_run_with_square_steps_result]
  exact (certified_layers_run_congr certified.1
    (PolynomialDdfCheckedLayerBudget63.Layers input) same
    quality.2.1 _ quality.2.2 _).symm

theorem checked_layer_work_square_steps_le_degree
    (input : SquareFreeSource63.Input) :
    (checkedLayerWork input).squareSteps ≤
      384 * ((denote input.value).natDegree *
          (denote input.value).natDegree +
        (denote input.value).natDegree) := by
  have good := PolynomialDdfCheckedLayerBudget63.traced_good input
  have bound := checked_layers_square_steps_le_degree input
  unfold checkedLayerWork
  rw [certified_layers_square_steps_eq _ _ _ good]
  exact bound

def factorWordsWithSquareSteps (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) : LayerWork :=
  checkedLayerWork (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)

theorem factor_words_with_square_steps_result
    (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithSquareSteps value nonempty).leaves =
      factorWords value nonempty := by
  rw [factorWordsWithSquareSteps,
    PolynomialEdfPublicFactorWords63.factor_words_uses_normalized_input]
  exact checked_layer_work_result _

theorem factor_words_square_steps_le_degree
    (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithSquareSteps value nonempty).squareSteps ≤
      384 * ((denote value).natDegree * (denote value).natDegree +
        (denote value).natDegree) := by
  have bound := checked_layer_work_square_steps_le_degree
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)
  rw [PolynomialEdfPublicFactorWords63.normalized_degree_eq value nonempty]
    at bound
  exact bound

end Cryptopals.PolynomialPublicDdfSquareSteps63
