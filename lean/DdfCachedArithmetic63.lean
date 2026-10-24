import PolynomialWordCanonical
import GF128WordFrobenius

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The cached Frobenius value used by the optimized DDF loop. Every
128-square update and modulus change preserves its exact congruence;
the computed cached gcd is the same coefficient list as the fresh gcd. -/
namespace Cryptopals.DdfCachedArithmetic63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordFrobenius PolynomialWordCanonical

abbrev Word := GF128Bit.Word

def remainder (modulus value : List Word) (nonempty : trimWords modulus ≠ []) : List Word :=
  (divideWords value modulus nonempty).2

def CacheLawN (modulus : List Word) (bits degree : Nat) (cached : List Word) : Prop :=
  denote modulus ∣ denote cached - X ^ ((2 ^ bits) ^ (degree - 1))

abbrev CacheLaw (modulus : List Word) (degree : Nat) (cached : List Word) : Prop :=
  CacheLawN modulus 128 degree cached

@[irreducible] def advanceN (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (steps : Nat) (cached : List Word) : List Word :=
  squareModIter modulus nonempty steps cached

abbrev advance (modulus : List Word) (nonempty : trimWords modulus ≠ []) (cached : List Word) : List Word :=
  advanceN modulus nonempty 128 cached

def bucket (modulus : List Word) (nonempty : trimWords modulus ≠ []) (cached : List Word) : List Word :=
  monicGcdWords modulus (addWords (advance modulus nonempty cached) [0, 1])

theorem remainder_congruent (modulus value : List Word) (nonempty : trimWords modulus ≠ []) :
    denote modulus ∣ denote (remainder modulus value nonempty) - denote value := by
  have division := (divideWords_correct value modulus nonempty).1
  refine ⟨-denote (divideWords value modulus nonempty).1, ?_⟩
  change denote (divideWords value modulus nonempty).2 - denote value = _
  rw [← division]
  ring

theorem initial_cache (modulus : List Word) (nonempty : trimWords modulus ≠ []) :
    CacheLaw modulus 1 (remainder modulus [0, 1] nonempty) := by
  simpa only [CacheLaw, CacheLawN, Nat.sub_self, pow_zero, pow_one, denote_XWords] using
    remainder_congruent modulus [0, 1] nonempty

theorem advanceN_congruent (modulus cached : List Word) (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    denote modulus ∣ denote (advanceN modulus nonempty steps cached) - denote cached ^ (2 ^ steps) := by
  rw [advanceN]
  exact squareModIter_congruent modulus cached nonempty steps

theorem modular_power_step (modulus old next : Polynomial GF128Rabin.GCMField)
    (q degree : Nat) (positive : 0 < degree)
    (law : modulus ∣ old - X ^ (q ^ (degree - 1))) (squared : modulus ∣ next - old ^ q) :
    modulus ∣ next - X ^ (q ^ degree) := by
  have powered := law.trans (sub_dvd_pow_sub_pow old
    (X ^ (q ^ (degree - 1))) q)
  have exponent : q ^ (degree - 1) * q = q ^ degree := by
    rw [← pow_succ]
    congr 1
    omega
  have combined : modulus ∣ next - (X ^ (q ^ (degree - 1))) ^ q := by
    simpa only [sub_add_sub_cancel] using dvd_add squared powered
  rw [← pow_mul, exponent] at combined
  exact combined

theorem advance_cacheN (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (bits degree : Nat) (positive : 0 < degree) (cached : List Word)
    (law : CacheLawN modulus bits degree cached) :
    CacheLawN modulus bits (degree + 1) (advanceN modulus nonempty bits cached) := by
  have result := modular_power_step (denote modulus) (denote cached)
    (denote (advanceN modulus nonempty bits cached)) (2 ^ bits) degree positive law
    (advanceN_congruent modulus cached nonempty bits)
  simpa only [CacheLawN, Nat.add_sub_cancel] using result

theorem advance_cache (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (degree : Nat) (positive : 0 < degree) (cached : List Word) (law : CacheLaw modulus degree cached) :
    CacheLaw modulus (degree + 1) (advance modulus nonempty cached) :=
  advance_cacheN modulus nonempty 128 degree positive cached law

theorem cached_bucket_eq (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (degree : Nat) (positive : 0 < degree) (cached : List Word) (law : CacheLaw modulus degree cached) :
    bucket modulus nonempty cached = degreeBucketWords modulus nonempty degree := by
  apply monic_gcd_words_congruent modulus _ _ nonempty
  have first := advance_cache modulus nonempty degree positive cached law
  simp only [CacheLaw, CacheLawN, Nat.add_sub_cancel] at first
  have second := frobeniusModWords_congruent modulus nonempty degree
  have difference := dvd_sub first second
  simp only [frobeniusDifferenceWords, denote_addWords]
  convert difference using 1
  ring

theorem reduce_cache (modulus next cached : List Word) (nonempty : trimWords next ≠ [])
    (degree : Nat) (divides : denote next ∣ denote modulus)
    (law : denote modulus ∣ denote cached - X ^ ((2 ^ 128) ^ degree)) :
    CacheLaw next (degree + 1) (remainder next cached nonempty) := by
  have reduced := remainder_congruent next cached nonempty
  have kept := divides.trans law
  change denote next ∣ denote (remainder next cached nonempty) - X ^ ((2 ^ 128) ^ degree)
  simpa only [sub_add_sub_cancel] using dvd_add reduced kept

end Cryptopals.DdfCachedArithmetic63
