import PolynomialPublicDdfBucketWork63
import GF128WordAddWork63

set_option autoImplicit false
set_option Elab.async false

/-! Coefficient-XOR and list-cell work for the public DDF Frobenius
difference. This is an additive charge on top of the square/gcd/quotient
subtotal, with three conservative evaluations per DDF round. -/
namespace Cryptopals.PolynomialPublicDdfAdditionWork63

open Polynomial GF128WordPolynomial GF128WordFrobenius
open GF128WordFactorization GF128WordFullFactorization
open PolynomialPublicDdfSquareSteps63 PolynomialPublicDdfBucketWork63

abbrev Word := GF128Bit.Word

def differenceAddition (state : DDFState) : GF128WordAddWork63.AddWork :=
  GF128WordAddWork63.addWordsWithWork
    (frobeniusModWords state.current state.currentNonempty state.degree)
    ([0, 1] : List Word)

theorem difference_addition_result (state : DDFState) :
    (differenceAddition state).result =
      frobeniusDifferenceWords state.current state.currentNonempty state.degree := by
  exact GF128WordAddWork63.add_words_work_result _ _

def differenceBitCellWork (state : DDFState) : Nat :=
  128 * (differenceAddition state).xors + (differenceAddition state).cells

theorem difference_bit_cell_work_le (state : DDFState) :
    differenceBitCellWork state ≤ 260 := by
  have xors := GF128WordAddWork63.add_words_xors_le_right
    (frobeniusModWords state.current state.currentNonempty state.degree)
    ([0, 1] : List Word)
  have cells := GF128WordAddWork63.add_words_cells_le_right
    (frobeniusModWords state.current state.currentNonempty state.degree)
    ([0, 1] : List Word)
  change (differenceAddition state).xors ≤ 2 at xors
  change (differenceAddition state).cells ≤ 4 at cells
  unfold differenceBitCellWork
  omega

def runAdditionWork : Nat → DDFState → Nat
  | 0, _ => 0
  | rounds + 1, state =>
      3 * differenceBitCellWork state +
        runAdditionWork rounds (ddfStep state)

theorem run_addition_work_le (rounds : Nat) (state : DDFState) :
    runAdditionWork rounds state ≤ rounds * (3 * 260) := by
  induction rounds generalizing state with
  | zero => simp [runAdditionWork]
  | succ rounds ih =>
      have head := difference_bit_cell_work_le state
      have tail := ih (ddfStep state)
      simp only [runAdditionWork, Nat.succ_mul]
      omega

def layerAdditionWork :
    (entries : List SquareFreeSource63.Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      runAdditionWork (entry.1.length - 1)
        (stateFor entry (good entry List.mem_cons_self)) +
      layerAdditionWork rest (fun later member =>
        good later (List.mem_cons_of_mem entry member))

theorem layer_addition_work_le (entries : List SquareFreeSource63.Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    layerAdditionWork entries good ≤ degreeSum entries * (3 * 260) := by
  induction entries with
  | nil => simp [layerAdditionWork, degreeSum]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem entry member)
      have head := run_addition_work_le
        (entry.1.length - 1) (stateFor entry first)
      have tail := ih later
      simp only [layerAdditionWork, degreeSum, Nat.add_mul]
      exact Nat.add_le_add head tail

def checkedAdditionWork (input : SquareFreeSource63.Input) : Nat :=
  layerAdditionWork (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)

theorem checked_addition_work_le_degree
    (input : SquareFreeSource63.Input) :
    checkedAdditionWork input ≤ (denote input.value).natDegree * (3 * 260) := by
  have bound := layer_addition_work_le
    (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
  have rounds := degree_sum_le_weight
    (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
  rw [PolynomialDdfCheckedLayerBudget63.traced_weight_eq_degree] at rounds
  exact bound.trans (Nat.mul_le_mul_right _ rounds)

def factorWordsAdditionWork (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  checkedAdditionWork
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)

theorem factor_words_addition_work_le_degree (value : List Word)
    (nonempty : trimWords value ≠ []) :
    factorWordsAdditionWork value nonempty ≤
      (denote value).natDegree * (3 * 260) := by
  have bound := checked_addition_work_le_degree
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)
  rw [PolynomialEdfPublicFactorWords63.normalized_degree_eq value nonempty]
    at bound
  exact bound

def publicDdfCoreBitCellCap (degree : Nat) : Nat :=
  publicDdfBitCellCap degree + degree * (3 * 260)

def publicDdfCoreBitCellWork (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  publicDdfBitCellWork value nonempty +
    factorWordsAdditionWork value nonempty

theorem public_ddf_core_bit_cell_work_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    publicDdfCoreBitCellWork value nonempty ≤
      publicDdfCoreBitCellCap (denote value).natDegree := by
  unfold publicDdfCoreBitCellWork publicDdfCoreBitCellCap
  exact Nat.add_le_add
    (public_ddf_bit_cell_work_le value nonempty)
    (factor_words_addition_work_le_degree value nonempty)

structure PublicDdfCoreWork where
  leaves : List (GF128WordEDF.EDFBucket × Nat)
  bitCellCharge : Nat

def factorWordsWithPublicDdfCoreWork (value : List Word)
    (nonempty : trimWords value ≠ []) : PublicDdfCoreWork :=
  ⟨(factorWordsWithPublicDdfWork value nonempty).leaves,
    publicDdfCoreBitCellWork value nonempty⟩

theorem factor_words_with_public_ddf_core_work_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithPublicDdfCoreWork value nonempty).leaves =
      factorWords value nonempty :=
  factor_words_with_public_ddf_work_result value nonempty

theorem factor_words_with_public_ddf_core_work_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithPublicDdfCoreWork value nonempty).bitCellCharge ≤
      publicDdfCoreBitCellCap (denote value).natDegree :=
  public_ddf_core_bit_cell_work_le value nonempty

end Cryptopals.PolynomialPublicDdfAdditionWork63
