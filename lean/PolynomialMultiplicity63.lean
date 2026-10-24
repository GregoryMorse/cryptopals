import PolynomialFinalSort63
import Mathlib.RingTheory.Multiplicity

set_option autoImplicit false

/-! Each returned exponent is the exact algebraic multiplicity, including
the original nonmonic input. Pairwise coprimality excludes split exponents. -/
namespace Cryptopals.PolynomialMultiplicity63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordSquareFree
open PolynomialNormalization63 PolynomialFinalSort63

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField
abbrev Entry := PolynomialNormalization63.Entry

theorem coprime_product (factor : Polynomial Field) (entries : List Entry)
    (coprime : ∀ entry ∈ entries, IsCoprime factor (denote entry.1)) : IsCoprime factor (yunProduct entries) := by
  induction entries with
  | nil => exact isCoprime_one_right
  | cons head rest ih =>
    exact (coprime head List.mem_cons_self).pow_right.mul_right
      (ih (fun entry member => coprime entry (List.mem_cons_of_mem _ member)))

theorem member_multiplicity (entries : List Entry)
    (coprime : entries.Pairwise (fun left right => IsCoprime (denote left.1) (denote right.1)))
    (entry : Entry) (member : entry ∈ entries) (irreducible : Irreducible (denote entry.1)) :
    emultiplicity (denote entry.1) (yunProduct entries) = entry.2 := by
  induction entries with
  | nil => cases member
  | cons head rest ih =>
    obtain ⟨headCoprime, tailCoprime⟩ := List.pairwise_cons.mp coprime
    rcases List.mem_cons.mp member with same | later
    · subst entry
      have allCoprime := coprime_product (denote head.1) rest headCoprime
      have notDivides : ¬denote head.1 ∣ yunProduct rest := fun divides => irreducible.not_isUnit (allCoprime.isUnit_of_dvd divides)
      rw [yunProduct, emultiplicity_mul irreducible.prime, emultiplicity_pow_self irreducible.ne_zero irreducible.not_isUnit,
        emultiplicity_eq_zero.mpr notDivides, add_zero]
    · have singleCoprime := (headCoprime entry later).symm
      have notDivides : ¬denote entry.1 ∣ denote head.1 := fun divides => irreducible.not_isUnit (singleCoprime.isUnit_of_dvd divides)
      rw [yunProduct, emultiplicity_mul irreducible.prime, emultiplicity_pow irreducible.prime,
        emultiplicity_eq_zero.mpr notDivides, mul_zero, zero_add]
      exact ih tailCoprime later

theorem scalar_unit (value : List Word) (nonempty : trimWords value ≠ []) :
    IsUnit (C (GF128Rabin.wordToField (PolynomialFinalSort63.factorNonzero value nonempty).leading)) := by
  apply Polynomial.isUnit_C.mpr
  apply isUnit_iff_ne_zero.mpr
  intro zero
  exact leading_nonzero value nonempty ((GF128Rabin.wordToField_eq_zero_iff _).mp zero)

theorem output_scalar_product (value : List Word) (nonempty : trimWords value ≠ []) :
    C (GF128Rabin.wordToField (PolynomialFinalSort63.factorNonzero value nonempty).leading) *
      yunProduct (PolynomialFinalSort63.factorNonzero value nonempty).entries = denote value := by
  rw [← reconstruct_denote, factor_reconstruction, denote_trimWords]

theorem output_multiplicity (value : List Word) (nonempty : trimWords value ≠ []) (entry : Entry)
    (member : entry ∈ (PolynomialFinalSort63.factorNonzero value nonempty).entries) :
    emultiplicity (denote entry.1) (denote value) = entry.2 := by
  have irreducible := (factor_irreducible value nonempty entry member).1
  have notScalar := irreducible.not_dvd_isUnit (scalar_unit value nonempty)
  rw [← output_scalar_product value nonempty, emultiplicity_mul irreducible.prime,
    emultiplicity_eq_zero.mpr notScalar, zero_add]
  exact member_multiplicity _ (factor_pairwise value nonempty) entry member irreducible

theorem output_power_dvd_iff (value : List Word) (nonempty : trimWords value ≠ []) (entry : Entry)
    (member : entry ∈ (PolynomialFinalSort63.factorNonzero value nonempty).entries) (power : Nat) :
    denote entry.1 ^ power ∣ denote value ↔ power ≤ entry.2 := by
  rw [pow_dvd_iff_le_emultiplicity, output_multiplicity value nonempty entry member]
  exact_mod_cast Iff.rfl

theorem output_multiplicity_nat (value : List Word) (nonempty : trimWords value ≠ []) (entry : Entry)
    (member : entry ∈ (PolynomialFinalSort63.factorNonzero value nonempty).entries) :
    multiplicity (denote entry.1) (denote value) = entry.2 :=
  multiplicity_eq_of_emultiplicity_eq_some (output_multiplicity value nonempty entry member)

theorem output_no_repeated_factors (value : List Word) (nonempty : trimWords value ≠ []) :
    ((PolynomialFinalSort63.factorNonzero value nonempty).entries.map Prod.fst).Nodup := by
  rw [List.nodup_iff_pairwise_ne, List.pairwise_map]
  apply List.pairwise_iff_forall_sublist.mpr
  intro left right sublist
  have coprime := (factor_pairwise value nonempty).forall_sublist sublist
  have member := sublist.subset (by simp : left ∈ [left, right])
  have irreducible := (factor_irreducible value nonempty left member).1
  intro same
  exact irreducible.not_isUnit (coprime.isUnit_of_dvd (by rw [same]))

theorem prime_divides_product (factor : Polynomial Field) (irreducible : Irreducible factor)
    (entries : List Entry) (divides : factor ∣ yunProduct entries) : ∃ entry ∈ entries, factor ∣ denote entry.1 := by
  induction entries with
  | nil => exact False.elim (irreducible.not_isUnit (isUnit_of_dvd_one divides))
  | cons head rest ih =>
    rcases irreducible.prime.dvd_mul.mp divides with first | later
    · exact ⟨head, List.mem_cons_self, irreducible.prime.dvd_of_dvd_pow first⟩
    · obtain ⟨entry, member, divides⟩ := ih later
      exact ⟨entry, List.mem_cons_of_mem _ member, divides⟩

theorem output_covers_irreducibles (value : List Word) (nonempty : trimWords value ≠ [])
    (factor : Polynomial Field) (irreducible : Irreducible factor) (divides : factor ∣ denote value) :
    ∃ entry ∈ (PolynomialFinalSort63.factorNonzero value nonempty).entries, Associated factor (denote entry.1) := by
  rw [← output_scalar_product value nonempty] at divides
  have dividesProduct := (irreducible.prime.dvd_mul.mp divides).resolve_left (irreducible.not_dvd_isUnit (scalar_unit value nonempty))
  obtain ⟨entry, member, entryDivides⟩ := prime_divides_product factor irreducible _ dividesProduct
  exact ⟨entry, member, irreducible.associated_of_dvd (factor_irreducible value nonempty entry member).1 entryDivides⟩

theorem output_unique_monic_factor (value : List Word) (nonempty : trimWords value ≠ [])
    (factor : Polynomial Field) (monic : factor.Monic) (irreducible : Irreducible factor) (divides : factor ∣ denote value) :
    ∃! entry, entry ∈ (PolynomialFinalSort63.factorNonzero value nonempty).entries ∧ denote entry.1 = factor := by
  obtain ⟨entry, member, associated⟩ := output_covers_irreducibles value nonempty factor irreducible divides
  have represents : denote entry.1 = factor :=
    (Polynomial.eq_of_monic_of_associated monic (factor_good value nonempty entry member).1 associated).symm
  refine ⟨entry, ⟨member, represents⟩, ?_⟩
  intro other valid
  have otherGood := factor_good value nonempty other valid.1
  have firstGood := factor_good value nonempty entry member
  have sameWords : other.1 = entry.1 := PolynomialWordCanonical.canonical_injective _ _ otherGood.2.1 firstGood.2.1
    (valid.2.trans represents.symm)
  have firstExponent := output_multiplicity value nonempty entry member
  have otherExponent := output_multiplicity value nonempty other valid.1
  rw [represents] at firstExponent
  rw [valid.2] at otherExponent
  have sameExponent : other.2 = entry.2 := by exact_mod_cast otherExponent.symm.trans firstExponent
  exact Prod.ext sameWords sameExponent

end Cryptopals.PolynomialMultiplicity63
