import PolynomialHexOrder63

set_option autoImplicit false

/-! Manual final degree/coefficient ordering with the source multiplicities
retained. Numeric and fixed-width hexadecimal order are proved equivalent. -/
namespace Cryptopals.PolynomialFinalSort63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordSquareFree PolynomialWordCanonical
open PolynomialNormalization63 PolynomialHexOrder63

abbrev Word := GF128Bit.Word
abbrev Entry := PolynomialNormalization63.Entry

def key (entry : Entry) : List Nat := numericKey entry.1

def insert (entry : Entry) : List Entry → List Entry
  | [] => [entry]
  | head :: rest => if key entry ≤ key head then entry :: head :: rest else head :: insert entry rest

def sort : List Entry → List Entry
  | [] => []
  | head :: rest => insert head (sort rest)

theorem insert_perm (entry : Entry) (entries : List Entry) : (insert entry entries).Perm (entry :: entries) := by
  induction entries with
  | nil => exact List.Perm.refl _
  | cons head rest ih =>
    simp only [insert]
    split
    · exact List.Perm.refl _
    · exact (List.Perm.cons head ih).trans (List.Perm.swap _ _ _)

theorem sort_perm (entries : List Entry) : (sort entries).Perm entries := by
  induction entries with
  | nil => exact List.Perm.refl _
  | cons head rest ih => exact (insert_perm head (sort rest)).trans (List.Perm.cons head ih)

theorem sort_mem (entry : Entry) (entries : List Entry) : entry ∈ sort entries ↔ entry ∈ entries := (sort_perm entries).mem_iff

def Ordered (entries : List Entry) : Prop := entries.Pairwise (fun left right => key left ≤ key right)

theorem insert_ordered (entry : Entry) (entries : List Entry) (ordered : Ordered entries) : Ordered (insert entry entries) := by
  induction entries with
  | nil => simp only [insert, Ordered, List.pairwise_singleton]
  | cons head rest ih =>
    obtain ⟨headBound, restOrdered⟩ := List.pairwise_cons.mp ordered
    simp only [insert]
    split
    · rename_i before
      apply List.pairwise_cons.mpr
      refine ⟨?_, ordered⟩
      intro other member
      rcases List.mem_cons.mp member with same | later
      · subst other; exact before
      · exact before.trans (headBound other later)
    · rename_i after
      apply List.pairwise_cons.mpr
      refine ⟨?_, ih restOrdered⟩
      intro other member
      rcases List.mem_cons.mp ((insert_perm entry rest).mem_iff.mp member) with same | later
      · subst other; exact le_of_not_ge after
      · exact headBound other later

theorem sort_ordered (entries : List Entry) : Ordered (sort entries) := by
  induction entries with
  | nil => exact List.Pairwise.nil
  | cons head rest ih => exact insert_ordered head (sort rest) ih

def atKey (selected : List Nat) (entries : List Entry) : List Entry := entries.filter (fun entry => key entry == selected)

theorem insert_at_key (selected : List Nat) (entry : Entry) (entries : List Entry) :
    atKey selected (insert entry entries) = if key entry = selected then entry :: atKey selected entries else atKey selected entries := by
  induction entries with
  | nil => by_cases same : key entry = selected <;> simp [atKey, insert, same]
  | cons head rest ih =>
    rw [insert]
    split
    · by_cases same : key entry = selected <;> simp [atKey, same]
    · rename_i after
      by_cases same : key entry = selected
      · have headDifferent : key head ≠ selected := fun equal => after (by rw [same, equal])
        simp only [atKey, List.filter_cons, beq_iff_eq, headDifferent, ite_false, same, ite_true]
        change atKey selected (insert entry rest) = entry :: atKey selected rest
        simpa only [same, ite_true] using ih
      · have tailEq : atKey selected (insert entry rest) = atKey selected rest := by simpa only [same, ite_false] using ih
        by_cases headSame : key head = selected
        · simpa only [atKey, List.filter_cons, beq_iff_eq, headSame, same, ite_true, ite_false] using congrArg (List.cons head) tailEq
        · simpa only [atKey, List.filter_cons, beq_iff_eq, headSame, same, ite_false] using tailEq

theorem sort_stable (selected : List Nat) (entries : List Entry) : atKey selected (sort entries) = atKey selected entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
    rw [sort, insert_at_key, ih]
    by_cases same : key head = selected <;> simp [atKey, same]

theorem sort_product (entries : List Entry) : yunProduct (sort entries) = yunProduct entries :=
  StableMultiplicitySort63.yun_product_perm (sort_perm entries)

def factorNonzero (value : List Word) (nonempty : trimWords value ≠ []) : Result :=
  let raw := PolynomialNormalization63.factorNonzero value nonempty
  ⟨raw.leading, sort raw.entries⟩

theorem factor_permutation (value : List Word) (nonempty : trimWords value ≠ []) :
    (factorNonzero value nonempty).entries.Perm (factors value nonempty) := by
  rw [factorNonzero, PolynomialNormalization63.factorNonzero]
  exact sort_perm _

theorem factor_good (value : List Word) (nonempty : trimWords value ≠ []) :
    ∀ entry ∈ (factorNonzero value nonempty).entries, SquareFreeSource63.Good entry := by
  intro entry member
  exact factors_good value nonempty entry ((factor_permutation value nonempty).mem_iff.mp member)

theorem factor_irreducible (value : List Word) (nonempty : trimWords value ≠ []) :
    ∀ entry ∈ (factorNonzero value nonempty).entries, Irreducible (denote entry.1) ∧ 0 < entry.2 := by
  intro entry member
  exact factors_irreducible value nonempty entry ((factor_permutation value nonempty).mem_iff.mp member)

theorem factor_pairwise (value : List Word) (nonempty : trimWords value ≠ []) :
    (factorNonzero value nonempty).entries.Pairwise (fun left right => IsCoprime (denote left.1) (denote right.1)) :=
  (factor_permutation value nonempty).symm.pairwise (factors_pairwise value nonempty) (fun relation => relation.symm)

theorem factor_numeric_ordered (value : List Word) (nonempty : trimWords value ≠ []) : Ordered (factorNonzero value nonempty).entries := sort_ordered _

theorem factor_ordinal_ordered (value : List Word) (nonempty : trimWords value ≠ []) :
    (factorNonzero value nonempty).entries.Pairwise (fun left right => ordinalKey left.1 ≤ ordinalKey right.1) := by
  exact (factor_numeric_ordered value nonempty).imp (fun relation => (numeric_ordinal_le _ _).mp relation)

theorem factor_python_ordered (value : List Word) (nonempty : trimWords value ≠ []) :
    (factorNonzero value nonempty).entries.Pairwise (fun left right => pythonKey left.1 ≤ pythonKey right.1) := by
  apply List.pairwise_iff_forall_sublist.mpr
  intro left right sublist
  have relation := (List.pairwise_iff_forall_sublist.mp (factor_numeric_ordered value nonempty)) sublist
  have memberLeft := sublist.subset (by simp : left ∈ [left, right])
  have memberRight := sublist.subset (by simp : right ∈ [left, right])
  have leftGood := factor_good value nonempty left memberLeft
  have rightGood := factor_good value nonempty right memberRight
  have leftNotEmpty : left.1 ≠ [] := by intro empty; exact leftGood.1.ne_zero (by rw [empty]; rfl)
  have rightNotEmpty : right.1 ≠ [] := by intro empty; exact rightGood.1.ne_zero (by rw [empty]; rfl)
  have order := not_congr (python_numeric_lt right.1 left.1 rightNotEmpty leftNotEmpty)
  exact not_lt.mp (order.mpr (not_lt.mpr relation))

theorem factor_reconstruction (value : List Word) (nonempty : trimWords value ≠ []) :
    reconstruct (factorNonzero value nonempty) = trimWords value := by
  apply canonical_injective _ _ (reconstruct_canonical _) (trimWords_idempotent value)
  rw [reconstruct_denote]
  change C (GF128Rabin.wordToField (PolynomialNormalization63.factorNonzero value nonempty).leading) *
    yunProduct (sort (PolynomialNormalization63.factorNonzero value nonempty).entries) = _
  rw [sort_product, scalar_reconstruction, denote_trimWords]

def checked (value : List Word) : Option Result := (PolynomialNormalization63.checked value).map fun raw => ⟨raw.leading, sort raw.entries⟩

theorem checked_accepts (value : List Word) (nonempty : trimWords value ≠ []) : checked value = some (factorNonzero value nonempty) := by
  rw [checked, PolynomialNormalization63.checked_accepts value nonempty]
  rfl

theorem checked_rejects_iff (value : List Word) : checked value = none ↔ denote value = 0 := by
  rw [checked, Option.map_eq_none_iff, PolynomialNormalization63.checked_rejects_iff]

end Cryptopals.PolynomialFinalSort63
