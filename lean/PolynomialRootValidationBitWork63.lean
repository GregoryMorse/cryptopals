import GF128WordDivisionBitWork63
import GF128WordDivisionCellWork63
import PolynomialWordRootReadoutWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! The Python/C# linear-roots routines validate each extracted root by an
additional remainder computation. Factorization already certifies those roots;
this module proves the repeated checks pass and charges their actual divides. -/
namespace Cryptopals.PolynomialRootValidationBitWork63

open Polynomial GF128WordPolynomial GF128WordDivision
open GF128WordDivisionBitWork63
open PolynomialWordRootReadout63

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

theorem linear_divisor_nonempty (root : Word) :
    trimWords [root, 1] ≠ [] := by
  have one : (1 : Word) ≠ 0 := by decide
  have canonical := trimWords_append_top [root] 1 one
  simpa using canonical ▸ (List.cons_ne_nil root [1])

theorem linear_divisor_denote (root : Word) :
    denote [root, 1] = X - C (GF128Rabin.wordToField root) := by
  let a := GF128Rabin.wordToField root
  have negA : -a = a := neg_word_to_field_eq root
  have negC : -(C a : Polynomial Field) = C a := by
    simpa only [map_neg] using congrArg (C : Field → Polynomial Field) negA
  change C a + X * (C (GF128Rabin.wordToField (1 : Word)) + X * 0) =
    X - C a
  rw [GF128Rabin.wordToField_one]
  simp only [map_one, mul_zero, add_zero, mul_one]
  rw [sub_eq_add_neg, negC]
  ring

theorem accepted_root_divides (value : List Word)
    (nonempty : trimWords value ≠ []) (root : Word)
    (member : root ∈ (rootsOfResultWord
      (PolynomialFinalSort63.factorNonzero value nonempty)).map Prod.fst) :
    denote [root, 1] ∣ denote value := by
  let result := PolynomialFinalSort63.factorNonzero value nonempty
  have accepted := PolynomialPostcondition63.factor_accepts value nonempty
  obtain ⟨pair, pairMember, fstEq⟩ := List.mem_map.mp member
  rcases pair with ⟨candidate, exponent⟩
  change candidate = root at fstEq
  subst candidate
  have good := PolynomialFinalSort63.factor_good value nonempty
  have refined := roots_of_result_word_refines result good
  have mapped : (GF128Rabin.wordToField root, exponent) ∈
      PolynomialComputedRoots.rootsOfResult result := by
    rw [← refined]
    exact List.mem_map.mpr ⟨(root, exponent), pairMember, rfl⟩
  have isRoot : (denote value).IsRoot (GF128Rabin.wordToField root) :=
    (PolynomialComputedRoots.result_root_iff accepted _).2 ⟨exponent, mapped⟩
  rw [linear_divisor_denote]
  exact Polynomial.dvd_iff_isRoot.mpr isRoot

theorem accepted_root_remainder_zero (value : List Word)
    (nonempty : trimWords value ≠ []) (root : Word)
    (member : root ∈ (rootsOfResultWord
      (PolynomialFinalSort63.factorNonzero value nonempty)).map Prod.fst) :
    (divideWords value [root, 1] (linear_divisor_nonempty root)).2 = [] := by
  exact (divideWords_exact_of_dvd value [root, 1]
    (linear_divisor_nonempty root)
    (accepted_root_divides value nonempty root member)).1

theorem accepted_root_checked_remainder_zero (value : List Word)
    (nonempty : trimWords value ≠ []) (root : Word)
    (member : root ∈ (rootsOfResultWord
      (PolynomialFinalSort63.factorNonzero value nonempty)).map Prod.fst) :
    (divideWordsWithBitWork value [root, 1]
      (linear_divisor_nonempty root)).remainder = [] := by
  have result := divide_words_bit_result value [root, 1]
    (linear_divisor_nonempty root)
  have remainder := congrArg Prod.snd result
  exact remainder.trans (accepted_root_remainder_zero value nonempty root member)

def validationBitCharge (value : List Word) : List Word → Nat
  | [] => 0
  | root :: rest =>
      (divideWordsWithBitWork value [root, 1]
        (linear_divisor_nonempty root)).bitCharge + 1 +
        validationBitCharge value rest

theorem validation_bit_charge_le (value roots : List Word) :
    validationBitCharge value roots ≤
      roots.length * (value.length * (516 * BitCap) + 1) := by
  induction roots with
  | nil => simp [validationBitCharge]
  | cons root rest ih =>
      have single := divide_words_bit_charge_le value [root, 1]
        (linear_divisor_nonempty root)
      have one : (divideWordsWithBitWork value [root, 1]
          (linear_divisor_nonempty root)).bitCharge ≤
          value.length * (516 * BitCap) := by
        simpa using single
      change (divideWordsWithBitWork value [root, 1]
          (linear_divisor_nonempty root)).bitCharge + 1 +
          validationBitCharge value rest ≤
        (rest.length + 1) * (value.length * (516 * BitCap) + 1)
      calc
        _ ≤ value.length * (516 * BitCap) + 1 +
            rest.length * (value.length * (516 * BitCap) + 1) := by omega
        _ = (rest.length + 1) * (value.length * (516 * BitCap) + 1) := by ring

theorem accepted_roots_count_le_degree (value : List Word)
    (nonempty : trimWords value ≠ []) :
    ((rootsOfResultWord
      (PolynomialFinalSort63.factorNonzero value nonempty)).map Prod.fst).length ≤
        (denote value).natDegree := by
  let result := PolynomialFinalSort63.factorNonzero value nonempty
  have accepted := PolynomialPostcondition63.factor_accepts value nonempty
  have good := PolynomialFinalSort63.factor_good value nonempty
  have same := word_roots_length_eq_abstract result good
  have bound := PolynomialComputedRoots.result_length_bound accepted
  simpa only [List.length_map] using same.le.trans bound

theorem admitted_validation_bit_cap (value : List Word)
    (nonempty : trimWords value ≠ [])
    (width : value.length ≤ 6)
    (degree : (denote value).natDegree ≤ 4) :
    validationBitCharge value
      ((rootsOfResultWord
        (PolynomialFinalSort63.factorNonzero value nonempty)).map Prod.fst) ≤
      1220567044 := by
  let roots := (rootsOfResultWord
    (PolynomialFinalSort63.factorNonzero value nonempty)).map Prod.fst
  have count : roots.length ≤ 4 :=
    (accepted_roots_count_le_degree value nonempty).trans degree
  have perRoot : value.length * (516 * BitCap) + 1 ≤ 305141761 := by
    simp only [BitCap]
    omega
  have charged := validation_bit_charge_le value roots
  calc
    validationBitCharge value roots ≤
        roots.length * (value.length * (516 * BitCap) + 1) := charged
    _ ≤ 4 * 305141761 := Nat.mul_le_mul count perRoot
    _ = 1220567044 := by decide


/-- Charge the source division's coefficient-list visits separately from
its fixed-width field bit positions. -/
def divisionCellBitCharge (value : List Word) (root : Word) : Nat :=
  128 * GF128WordDivisionCellWork63.loopCellVisits
    (trimWords value).length (trimWords [root, 1])
    (linear_divisor_nonempty root) (trimWords value)
    (List.replicate
      (quotientSize (trimWords value) (trimWords [root, 1])) 0)

theorem division_cell_bit_charge_le (value : List Word) (root : Word) :
    divisionCellBitCharge value root ≤
      128 * (value.length * (4 * value.length + 1)) := by
  have cells := GF128WordDivisionCellWork63.divide_words_cell_visits_input_le
    value [root, 1] (linear_divisor_nonempty root)
  unfold divisionCellBitCharge
  have scaled := Nat.mul_le_mul_left 128 cells
  simpa only [List.length_cons, List.length_nil, Nat.zero_add,
    Nat.reduceAdd, show 2 * value.length + 2 * value.length + 1 =
      4 * value.length + 1 by omega] using scaled

def validationCellBitCharge (value : List Word) : List Word → Nat
  | [] => 0
  | root :: rest =>
      divisionCellBitCharge value root + validationCellBitCharge value rest

theorem validation_cell_bit_charge_le (value roots : List Word) :
    validationCellBitCharge value roots ≤
      roots.length * (128 * (value.length * (4 * value.length + 1))) := by
  induction roots with
  | nil => simp [validationCellBitCharge]
  | cons root rest ih =>
      have head := division_cell_bit_charge_le value root
      change divisionCellBitCharge value root +
          validationCellBitCharge value rest ≤
        (rest.length + 1) * (128 * (value.length * (4 * value.length + 1)))
      calc
        _ ≤ 128 * (value.length * (4 * value.length + 1)) +
            rest.length * (128 * (value.length * (4 * value.length + 1))) := by omega
        _ = (rest.length + 1) *
            (128 * (value.length * (4 * value.length + 1))) := by ring

theorem admitted_validation_cell_bit_cap (value : List Word)
    (nonempty : trimWords value ≠ [])
    (width : value.length ≤ 6)
    (degree : (denote value).natDegree ≤ 4) :
    validationCellBitCharge value
      ((rootsOfResultWord
        (PolynomialFinalSort63.factorNonzero value nonempty)).map Prod.fst) ≤
      76800 := by
  let roots := (rootsOfResultWord
    (PolynomialFinalSort63.factorNonzero value nonempty)).map Prod.fst
  have count : roots.length ≤ 4 :=
    (accepted_roots_count_le_degree value nonempty).trans degree
  have linear : 4 * value.length + 1 ≤ 25 := by omega
  have perRoot : 128 * (value.length * (4 * value.length + 1)) ≤ 19200 := by
    have product := Nat.mul_le_mul width linear
    exact (Nat.mul_le_mul_left 128 product).trans (by decide)
  have charged := validation_cell_bit_charge_le value roots
  calc
    validationCellBitCharge value roots ≤
        roots.length * (128 * (value.length * (4 * value.length + 1))) := charged
    _ ≤ 4 * 19200 := Nat.mul_le_mul count perRoot
    _ = 76800 := by decide
end Cryptopals.PolynomialRootValidationBitWork63