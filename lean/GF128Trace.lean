import GF128Rabin

/-! The executable 128-squaring trace and the coefficient basis used for splitting. -/
namespace Cryptopals.GF128Trace

open Polynomial

set_option maxRecDepth 10000

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

def wordBasis (index : Fin 128) : Word := (1 : Word) <<< index.val

theorem widen_wordBasis (index : Fin 128) :
    GF128Polynomial.widen (wordBasis index) =
      (1 : GF128Bit.Wide) <<< index.val := by
  have small : 2 ^ index.val < 2 ^ 128 :=
    Nat.pow_lt_pow_right (by decide) index.isLt
  apply BitVec.eq_of_toNat_eq
  simp [wordBasis, GF128Polynomial.widen, BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]
  change 2 ^ index.val % 2 ^ 128 % 2 ^ 256 = 2 ^ index.val % 2 ^ 256
  rw [Nat.mod_eq_of_lt small]

theorem wordBasis_maps_to_powerBasis (index : Fin 128) :
    GF128Rabin.wordToField (wordBasis index) =
      (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis
        ⟨index.val, by
          change index.val < GF128Polynomial.modulus.natDegree
          simpa only [GF128Polynomial.modulus_natDegree] using index.isLt⟩ := by
  rw [GF128Rabin.wordToField, widen_wordBasis,
    GF128Polynomial.denote_single_bit _ (by omega)]
  rw [(AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis_eq_pow]
  rw [map_pow, AdjoinRoot.powerBasis_gen, AdjoinRoot.mk_X]

def traceFuel : Nat → Word → Word → Word
  | 0, _, result => result
  | steps + 1, term, result =>
      traceFuel steps (GF128Bit.multiply term term) (result ^^^ term)

def traceValue (value : Word) : Word := traceFuel 128 value 0

theorem square_power (value : Field) (index : Nat) :
    (value * value) ^ (2 ^ index) = value ^ (2 ^ (index + 1)) := by
  rw [← pow_two, ← pow_mul, pow_succ]
  congr 1
  exact Nat.mul_comm _ _

theorem traceFuel_refines_field (steps : Nat) (term result : Word) :
    GF128Rabin.wordToField (traceFuel steps term result) =
      GF128Rabin.wordToField result +
        ∑ index ∈ Finset.range steps, GF128Rabin.wordToField term ^ (2 ^ index) := by
  induction steps generalizing term result with
  | zero => simp [traceFuel]
  | succ steps inductionHypothesis =>
      rw [traceFuel, inductionHypothesis, GF128Rabin.word_xor_refines_field,
        GF128Rabin.word_multiply_refines_field, Finset.sum_range_succ']
      simp only [square_power, pow_zero, pow_one]
      abel

theorem field_dimension : Module.finrank (ZMod 2) Field = 128 := by
  calc
    Module.finrank (ZMod 2) Field =
        (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).dim :=
      (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).finrank
    _ = GF128Polynomial.modulus.natDegree := rfl
    _ = 128 := GF128Polynomial.modulus_natDegree

theorem traceValue_refines_algebra_trace (value : Word) :
    GF128Rabin.wordToField (traceValue value) =
      algebraMap (ZMod 2) Field
        (Algebra.trace (ZMod 2) Field (GF128Rabin.wordToField value)) := by
  let _ : Finite Field := Finite.of_injective
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr
    (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis.repr.injective
  have zero : GF128Rabin.wordToField 0 = 0 :=
    (GF128Rabin.wordToField_eq_zero_iff 0).2 rfl
  rw [traceValue, traceFuel_refines_field, zero, zero_add]
  have formula := FiniteField.algebraMap_trace_eq_sum_pow (ZMod 2) Field
    (GF128Rabin.wordToField value)
  simpa only [field_dimension, show Nat.card (ZMod 2) = 2 by simp] using formula.symm

theorem executable_trace_basis_separates (delta : Word) (nonzero : delta ≠ 0) :
    ∃ index : Fin 128,
      traceValue (GF128Bit.multiply delta (wordBasis index)) ≠ 0 := by
  have imageNonzero : GF128Rabin.wordToField delta ≠ 0 := by
    intro zero
    exact nonzero ((GF128Rabin.wordToField_eq_zero_iff delta).mp zero)
  obtain ⟨index, separates⟩ :=
    GF128Rabin.trace_power_basis_separates (GF128Rabin.wordToField delta) imageNonzero
  let bit : Fin 128 :=
    ⟨index.val, by simpa only [GF128Polynomial.modulus_natDegree] using index.isLt⟩
  refine ⟨bit, ?_⟩
  intro zeroTrace
  have mapped : GF128Rabin.wordToField (wordBasis bit) =
      (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis index := by
    rw [wordBasis_maps_to_powerBasis]
    congr 1
  have image := congrArg GF128Rabin.wordToField zeroTrace
  rw [traceValue_refines_algebra_trace, GF128Rabin.word_multiply_refines_field, mapped] at image
  have zero : GF128Rabin.wordToField 0 = 0 :=
    (GF128Rabin.wordToField_eq_zero_iff 0).2 rfl
  rw [zero] at image
  apply separates
  apply (algebraMap (ZMod 2) Field).injective
  simpa only [map_zero] using image

theorem traceValue_xor (left right : Word) :
    traceValue (left ^^^ right) = traceValue left ^^^ traceValue right := by
  apply GF128Rabin.wordToField_injective
  rw [GF128Rabin.word_xor_refines_field,
    traceValue_refines_algebra_trace, traceValue_refines_algebra_trace,
    traceValue_refines_algebra_trace, GF128Rabin.word_xor_refines_field,
    map_add, map_add]

theorem traceValue_separates_distinct (left right : Word) (distinct : left ≠ right) :
    ∃ index : Fin 128,
      traceValue (GF128Bit.multiply left (wordBasis index)) ≠
        traceValue (GF128Bit.multiply right (wordBasis index)) := by
  have deltaNonzero : left ^^^ right ≠ 0 := by
    intro zero
    exact distinct (BitVec.xor_eq_zero_iff.mp zero)
  obtain ⟨index, separates⟩ :=
    executable_trace_basis_separates (left ^^^ right) deltaNonzero
  refine ⟨index, ?_⟩
  rw [GF128Bit.multiply_xor_left, traceValue_xor] at separates
  intro equal
  apply separates
  rw [equal, BitVec.xor_self]
  rfl

end Cryptopals.GF128Trace
