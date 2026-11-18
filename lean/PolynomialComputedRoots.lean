import PolynomialFactorRoots
import PolynomialPostcondition63

set_option autoImplicit false

/-! Root semantics of the computed factorization of a coefficient list.
The result distinguishes the zero polynomial from a nonzero polynomial
with an empty root list. All inputs are ordinary polynomial coefficients. -/
namespace Cryptopals.PolynomialComputedRoots

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordSquareFree

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField
abbrev Entry := PolynomialNormalization63.Entry
abbrev Result := PolynomialNormalization63.Result

noncomputable def denoteEntries (entries : List Entry) : List (Field[X] × ℕ) :=
  entries.map fun (coefficients, exponent) => (denote coefficients, exponent)

theorem denote_entries_product (entries : List Entry) :
    PolynomialFactorRoots.product (denoteEntries entries) = yunProduct entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
    obtain ⟨coefficients, exponent⟩ := entry
    simp only [denoteEntries, List.map_cons, PolynomialFactorRoots.product, List.prod_cons,
      yunProduct]
    exact congrArg (fun product => denote coefficients ^ exponent * product) ih

noncomputable def rootsOfResult (result : Result) : List (Field × ℕ) :=
  PolynomialFactorRoots.entries (denoteEntries result.entries)

noncomputable def roots (coefficients : List Word) : Option (List (Field × ℕ)) :=
  (PolynomialPostcondition63.factor coefficients).map rootsOfResult

private theorem factor_input {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    ∃ nonempty : trimWords coefficients ≠ [],
      result = PolynomialFinalSort63.factorNonzero coefficients nonempty := by
  have nonzero : denote coefficients ≠ 0 := by
    intro zero
    rw [(PolynomialPostcondition63.factor_rejects_iff coefficients).mpr zero] at accepted
    cases accepted
  have nonempty := trimWords_nonempty_of_denote_nonzero coefficients nonzero
  exact ⟨nonempty, Option.some.inj (accepted.symm.trans
    (PolynomialPostcondition63.factor_accepts coefficients nonempty))⟩

private theorem leading_nonzero {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    GF128Rabin.wordToField result.leading ≠ 0 := by
  obtain ⟨nonempty, rfl⟩ := factor_input accepted
  intro zero
  exact PolynomialNormalization63.leading_nonzero coefficients nonempty
    ((GF128Rabin.wordToField_eq_zero_iff _).mp zero)

theorem computed_factorization {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    denote coefficients = C (GF128Rabin.wordToField result.leading) *
      PolynomialFactorRoots.product (denoteEntries result.entries) := by
  obtain ⟨nonempty, rfl⟩ := factor_input accepted
  rw [denote_entries_product, ← PolynomialNormalization63.reconstruct_denote,
    PolynomialFinalSort63.factor_reconstruction, denote_trimWords]

private theorem factor_properties {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    (∀ entry ∈ denoteEntries result.entries, entry.1.Monic) ∧
    (∀ entry ∈ denoteEntries result.entries, Irreducible entry.1) ∧
    (denoteEntries result.entries).Pairwise (fun left right => IsCoprime left.1 right.1) := by
  obtain ⟨nonempty, rfl⟩ := factor_input accepted
  refine ⟨?_, ?_, List.pairwise_map.mpr (PolynomialFinalSort63.factor_pairwise coefficients nonempty)⟩
  · intro entry member
    obtain ⟨source, occurs, rfl⟩ := List.mem_map.mp member
    exact (PolynomialFinalSort63.factor_good coefficients nonempty source occurs).1
  · intro entry member
    obtain ⟨source, occurs, rfl⟩ := List.mem_map.mp member
    exact (PolynomialFinalSort63.factor_irreducible coefficients nonempty source occurs).1

theorem result_roots {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    (denote coefficients).roots = PolynomialFactorRoots.expand (rootsOfResult result) := by
  obtain ⟨monic, irreducible, _⟩ := factor_properties accepted
  exact PolynomialFactorRoots.factorization_roots _ _ _ (leading_nonzero accepted)
    (computed_factorization accepted) monic irreducible

theorem result_nodup {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    ((rootsOfResult result).map Prod.fst).Nodup := by
  obtain ⟨monic, _, coprime⟩ := factor_properties accepted
  exact PolynomialFactorRoots.entries_nodup _ monic coprime

theorem result_positive {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result)
    {root : Field} {exponent : ℕ} (member : (root, exponent) ∈ rootsOfResult result) : 0 < exponent := by
  obtain ⟨nonempty, rfl⟩ := factor_input accepted
  obtain ⟨entry, occurs, readout⟩ := List.mem_filterMap.mp member
  obtain ⟨source, sourceOccurs, rfl⟩ := List.mem_map.mp occurs
  cases found : PolynomialFactorRoots.linearRoot (denote source.1) with
  | none => simp [found] at readout
  | some location =>
    simp only [found, Option.map_some, Option.some.injEq, Prod.mk.injEq] at readout
    rw [← readout.2]
    exact (PolynomialFinalSort63.factor_irreducible coefficients nonempty source sourceOccurs).2

theorem result_root_iff {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) (root : Field) :
    (denote coefficients).IsRoot root ↔ ∃ exponent, (root, exponent) ∈ rootsOfResult result := by
  obtain ⟨monic, irreducible, _⟩ := factor_properties accepted
  exact (PolynomialFactorRoots.factorization_root_iff (leading_nonzero accepted)
    (computed_factorization accepted) monic irreducible root).trans
    ⟨fun ⟨exponent, member, _⟩ => ⟨exponent, member⟩,
      fun ⟨exponent, member⟩ => ⟨exponent, member, result_positive accepted member⟩⟩

theorem result_multiplicity {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result)
    {root : Field} {exponent : ℕ} (member : (root, exponent) ∈ rootsOfResult result) :
    rootMultiplicity root (denote coefficients) = exponent := by
  obtain ⟨monic, irreducible, coprime⟩ := factor_properties accepted
  exact PolynomialFactorRoots.entry_multiplicity (leading_nonzero accepted)
    (computed_factorization accepted) monic irreducible coprime member

theorem result_length_bound {coefficients : List Word} {result : Result}
    (accepted : PolynomialPostcondition63.factor coefficients = some result) :
    (rootsOfResult result).length ≤ (denote coefficients).natDegree := by
  obtain ⟨nonempty, rfl⟩ := factor_input accepted
  refine (PolynomialFactorRoots.entries_length_le _).trans ?_
  simp only [denoteEntries, List.length_map]
  rw [(PolynomialFinalSort63.factor_permutation coefficients nonempty).length_eq]
  exact PolynomialNormalization63.factors_length_bound coefficients nonempty

theorem roots_none_iff (coefficients : List Word) : roots coefficients = none ↔ denote coefficients = 0 := by
  rw [← PolynomialPostcondition63.factor_rejects_iff]
  unfold roots
  cases PolynomialPostcondition63.factor coefficients <;> simp

theorem roots_constant (coefficients : List Word) (nonempty : trimWords coefficients ≠ [])
    (constant : (denote coefficients).natDegree = 0) : roots coefficients = some [] := by
  simp [roots, PolynomialPostcondition63.factor_constant coefficients nonempty constant, rootsOfResult,
    denoteEntries, PolynomialFactorRoots.entries]

theorem roots_correct (coefficients : List Word) (nonzero : denote coefficients ≠ 0) :
    ∃ entries, roots coefficients = some entries ∧
      (denote coefficients).roots = PolynomialFactorRoots.expand entries ∧
      (entries.map Prod.fst).Nodup ∧ entries.length ≤ (denote coefficients).natDegree ∧
      (∀ root, (denote coefficients).IsRoot root ↔ ∃ exponent, (root, exponent) ∈ entries) ∧
      ∀ root exponent, (root, exponent) ∈ entries →
        0 < exponent ∧ rootMultiplicity root (denote coefficients) = exponent := by
  have nonempty := trimWords_nonempty_of_denote_nonzero coefficients nonzero
  have accepted := PolynomialPostcondition63.factor_accepts coefficients nonempty
  refine ⟨rootsOfResult _, by simp [roots, accepted], result_roots accepted, result_nodup accepted,
    result_length_bound accepted, result_root_iff accepted, ?_⟩
  exact fun _ _ member => ⟨result_positive accepted member, result_multiplicity accepted member⟩

end Cryptopals.PolynomialComputedRoots
