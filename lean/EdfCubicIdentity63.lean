import EdfProperGcd63
import PolynomialWordPower63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The computed cubic exponent in a finite irreducible component. The
preliminary manual gcd supplies nonvanishing; no output-distribution or
randomness assumption is attached to the eight deterministic source seeds. -/
namespace Cryptopals.EdfCubicIdentity63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD
open PolynomialWordCanonical PolynomialWordPower63

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

def componentExponent (degree : Nat) : Nat := (2 ^ (128 * degree) - 1) / 3

theorem three_divides_even_power_sub_one (pairs : Nat) : 3 ∣ 2 ^ (2 * pairs) - 1 := by
  have residue : 2 ^ (2 * pairs) % 3 = 1 := by
    rw [pow_mul, Nat.pow_mod]
    norm_num
  exact (show Nat.ModEq 3 1 (2 ^ (2 * pairs)) from residue.symm).dvd'

theorem component_exponent_exact (degree : Nat) :
    componentExponent degree * 3 = 2 ^ (128 * degree) - 1 := by
  apply Nat.div_mul_cancel
  convert three_divides_even_power_sub_one (64 * degree) using 1
  congr 2
  omega

theorem component_exponent_lt (degree : Nat) : componentExponent degree < 2 ^ (128 * degree) := by
  have positive : 0 < 2 ^ (128 * degree) := pow_pos (by decide) _
  have divided := Nat.div_le_self (2 ^ (128 * degree) - 1) 3
  unfold componentExponent
  omega

theorem cubic_iterations_bound (degree : Nat) : iterations (componentExponent degree) ≤ 128 * degree :=
  iterations_le_bits (128 * degree) _ (component_exponent_lt degree)

theorem cubic_multiplications_bound (degree : Nat) : multiplications (componentExponent degree) ≤ 256 * degree := by
  have bound := multiplications_le_bits (128 * degree) _ (component_exponent_lt degree)
  omega

theorem component_cardinality (factor : Polynomial Field) (irreducible : Irreducible factor) :
    Nat.card (AdjoinRoot factor) = 2 ^ (128 * factor.natDegree) := by
  let _ : Fact (Irreducible factor) := ⟨irreducible⟩
  let _ : _root_.Field (AdjoinRoot factor) := inferInstance
  let _ : Finite Field := Finite.of_surjective GF128Rabin.wordToField GF128Rabin.wordToField_bijective.2
  let _ : Fintype Field := Fintype.ofFinite Field
  let _ : Finite (AdjoinRoot factor) := Finite.of_injective
    (AdjoinRoot.powerBasis irreducible.ne_zero).basis.repr
    (AdjoinRoot.powerBasis irreducible.ne_zero).basis.repr.injective
  let _ : Fintype (AdjoinRoot factor) := Fintype.ofFinite _
  have extensionDegree : Module.finrank Field (AdjoinRoot factor) = factor.natDegree := by
    calc
      _ = (AdjoinRoot.powerBasis irreducible.ne_zero).dim :=
        (AdjoinRoot.powerBasis irreducible.ne_zero).finrank
      _ = factor.natDegree := rfl
  rw [Nat.card_eq_fintype_card, Module.card_eq_pow_finrank (K := Field), extensionDegree,
    ← Nat.card_eq_fintype_card, GF128Rabin.gcm_field_cardinality, ← pow_mul]

theorem cubic_in_field {E : Type*} [_root_.Field E] [Finite E]
    (degree : Nat) (cardinality : Nat.card E = 2 ^ (128 * degree))
    (value : E) (nonzero : value ≠ 0) : (value ^ componentExponent degree) ^ 3 = 1 := by
  let _ : Fintype E := Fintype.ofFinite E
  have fermat := FiniteField.pow_card_sub_one_eq_one value nonzero
  rw [← Nat.card_eq_fintype_card, cardinality] at fermat
  rw [← pow_mul, component_exponent_exact]
  exact fermat

theorem unit_gcd_component_nonzero (modulus seed : List Word)
    (unitGcd : monicGcdWords seed modulus = [1])
    (factor : Polynomial Field) (irreducible : Irreducible factor)
    (factorDivides : factor ∣ denote modulus) :
    aeval (AdjoinRoot.root factor) (denote seed) ≠ 0 := by
  intro zero
  have seedDivides : factor ∣ denote seed := AdjoinRoot.mk_eq_zero.mp (by
    simpa only [AdjoinRoot.aeval_eq] using zero)
  have dividesGcd := (monicGcdWords_universal seed modulus).2.2 factor seedDivides factorDivides
  rw [unitGcd, denote_one] at dividesGcd
  exact irreducible.not_isUnit (isUnit_of_dvd_one dividesGcd)

theorem word_cubic_component (modulus seed : List Word) (nonempty : trimWords modulus ≠ [])
    (degree : Nat) (unitGcd : monicGcdWords seed modulus = [1])
    (factor : Polynomial Field) (irreducible : Irreducible factor)
    (factorDivides : factor ∣ denote modulus) (factorDegree : factor.natDegree = degree) :
    (aeval (AdjoinRoot.root factor)
      (denote (powerWords modulus nonempty seed (componentExponent degree)))) ^ 3 = 1 := by
  let _ : Fact (Irreducible factor) := ⟨irreducible⟩
  let _ : _root_.Field (AdjoinRoot factor) := inferInstance
  let _ : Finite Field := Finite.of_surjective GF128Rabin.wordToField GF128Rabin.wordToField_bijective.2
  let _ : Fintype Field := Fintype.ofFinite Field
  let _ : Finite (AdjoinRoot factor) := Finite.of_injective
    (AdjoinRoot.powerBasis irreducible.ne_zero).basis.repr
    (AdjoinRoot.powerBasis irreducible.ne_zero).basis.repr.injective
  have rootOf : aeval (AdjoinRoot.root factor) (denote modulus) = 0 := by
    rw [AdjoinRoot.aeval_eq]
    exact AdjoinRoot.mk_eq_zero.mpr factorDivides
  rw [powerWords_at_root modulus seed nonempty _ _ rootOf]
  apply cubic_in_field degree
    (by rw [component_cardinality factor irreducible, factorDegree])
  exact unit_gcd_component_nonzero modulus seed unitGcd factor irreducible factorDivides

def mixedSeed (counter : Nat) : List Word :=
  let word := BitVec.ofNat 128 counter
  trimWords [word, 1, GF128Bit.multiply word word ^^^ 1]

def mixedCounters : List Nat := (List.range 8).map Nat.succ

theorem mixed_counters_length : mixedCounters.length = 8 := by decide +kernel

theorem mixed_counters_mem (counter : Nat) : counter ∈ mixedCounters ↔ 1 ≤ counter ∧ counter ≤ 8 := by
  simp only [mixedCounters, List.mem_map, List.mem_range]
  constructor
  · rintro ⟨index, bound, rfl⟩
    omega
  · intro bound
    exact ⟨counter - 1, by omega, by omega⟩

theorem mixed_counter_word_exact (counter : Nat) (membership : counter ∈ mixedCounters) :
    (BitVec.ofNat 128 counter).toNat = counter := by
  have bound := (mixed_counters_mem counter).mp membership
  simp only [BitVec.toNat_ofNat]
  apply Nat.mod_eq_of_lt
  have large : 8 < 2 ^ 128 := by norm_num
  omega

theorem mixed_seed_canonical (counter : Nat) : trimWords (mixedSeed counter) = mixedSeed counter :=
  trimWords_idempotent _

/-- The counter is a binary coefficient word, not its natural-number cast
into a field of characteristic two. -/
theorem mixed_seed_denote (counter : Nat) : denote (mixedSeed counter) =
    C (GF128Rabin.wordToField (BitVec.ofNat 128 counter)) + X +
      X ^ 2 * C ((GF128Rabin.wordToField (BitVec.ofNat 128 counter)) ^ 2 + 1) := by
  simp only [mixedSeed, denote_trimWords, denote, GF128Rabin.wordToField_one,
    GF128Rabin.word_xor_refines_field, GF128Rabin.word_multiply_refines_field,
    mul_zero, add_zero, map_one, map_add, map_mul, map_pow]
  ring

theorem eight_seed_iterations_bound (degree : Nat) : 8 * iterations (componentExponent degree) ≤ 1024 * degree := by
  have bound := cubic_iterations_bound degree
  omega

theorem eight_seed_multiplications_bound (degree : Nat) :
    8 * multiplications (componentExponent degree) ≤ 2048 * degree := by
  have bound := cubic_multiplications_bound degree
  omega

def cubicSeed (modulus seed : List Word) (nonempty : trimWords modulus ≠ []) (degree : Nat) : List Word :=
  addCanonical (powerWords modulus nonempty seed (componentExponent degree)) [1]

theorem cubic_seed_canonical (modulus seed : List Word) (nonempty : trimWords modulus ≠ []) (degree : Nat) :
    trimWords (cubicSeed modulus seed nonempty degree) = cubicSeed modulus seed nonempty degree :=
  trimWords_idempotent _

private theorem negative_one {E : Type*} [CommRing E] [Algebra Field E] : (-1 : E) = 1 := by
  have selfZero := GF128Rabin.word_xor_refines_field (1 : Word) 1
  rw [BitVec.xor_self] at selfZero
  change GF128Rabin.wordToField (0 : Word) = _ at selfZero
  rw [(GF128Rabin.wordToField_eq_zero_iff 0).2 rfl,
    GF128Rabin.wordToField_one] at selfZero
  have mapped := congrArg (algebraMap Field E) selfZero.symm
  have sum : (1 : E) + 1 = 0 := by simpa only [map_add, map_one, map_zero] using mapped
  exact (eq_neg_of_add_eq_zero_left sum).symm

theorem cubic_seed_at_root {E : Type*} [CommRing E] [Algebra Field E]
    (modulus seed : List Word) (nonempty : trimWords modulus ≠ []) (degree : Nat) (root : E) :
    aeval root (denote (cubicSeed modulus seed nonempty degree)) = 0 ↔
      aeval root (denote (powerWords modulus nonempty seed (componentExponent degree))) = 1 := by
  rw [cubicSeed, denote_addCanonical, denote_one, map_add, map_one, add_eq_zero_iff_eq_neg, negative_one]

theorem cubic_gcd_component_iff (modulus seed : List Word) (nonempty : trimWords modulus ≠ [])
    (degree : Nat) (factor : Polynomial Field) (factorDivides : factor ∣ denote modulus) :
    factor ∣ denote (monicGcdWords (cubicSeed modulus seed nonempty degree) modulus) ↔
      aeval (AdjoinRoot.root factor)
        (denote (powerWords modulus nonempty seed (componentExponent degree))) = 1 := by
  have dividesSeed : factor ∣ denote (cubicSeed modulus seed nonempty degree) ↔
      aeval (AdjoinRoot.root factor) (denote (cubicSeed modulus seed nonempty degree)) = 0 := by
    rw [AdjoinRoot.aeval_eq, AdjoinRoot.mk_eq_zero]
  rw [← cubic_seed_at_root, ← dividesSeed]
  constructor
  · exact fun divides => divides.trans (monicGcdWords_universal _ _).1
  · exact fun divides => (monicGcdWords_universal _ _).2.2 factor divides factorDivides

end Cryptopals.EdfCubicIdentity63
