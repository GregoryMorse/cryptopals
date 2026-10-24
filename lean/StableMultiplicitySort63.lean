import YunSource63

set_option autoImplicit false

/-! Manual stable multiplicity sorting, including exact preservation of
each equal-key subsequence. Products and all factor multiplicities survive. -/
namespace Cryptopals.StableMultiplicitySort63

open GF128WordPolynomial GF128WordSquareFree YunSource63

def insert (entry : Entry) : List Entry → List Entry
  | [] => [entry]
  | head :: rest => if entry.2 ≤ head.2 then entry :: head :: rest else head :: insert entry rest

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

theorem sort_length (entries : List Entry) : (sort entries).length = entries.length := (sort_perm entries).length_eq

def Ordered (entries : List Entry) : Prop := entries.Pairwise (fun left right => left.2 ≤ right.2)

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
      have original := (insert_perm entry rest).mem_iff.mp member
      rcases List.mem_cons.mp original with same | later
      · subst other; omega
      · exact headBound other later

theorem sort_ordered (entries : List Entry) : Ordered (sort entries) := by
  induction entries with
  | nil => exact List.Pairwise.nil
  | cons head rest ih => exact insert_ordered head (sort rest) ih

def atKey (key : Nat) (entries : List Entry) : List Entry := entries.filter (fun entry => entry.2 == key)

theorem insert_at_key (key : Nat) (entry : Entry) (entries : List Entry) :
    atKey key (insert entry entries) = if entry.2 = key then entry :: atKey key entries else atKey key entries := by
  induction entries with
  | nil => by_cases same : entry.2 = key <;> simp [atKey, insert, same]
  | cons head rest ih =>
    rw [insert]
    split
    · by_cases same : entry.2 = key <;> simp [atKey, same]
    · rename_i after
      by_cases same : entry.2 = key
      · have headDifferent : head.2 ≠ key := by omega
        simp only [atKey, List.filter_cons, beq_iff_eq, headDifferent, ite_false, same, ite_true]
        change atKey key (insert entry rest) = entry :: atKey key rest
        simpa only [same, ite_true] using ih
      · have tailEq : atKey key (insert entry rest) = atKey key rest := by simpa only [same, ite_false] using ih
        by_cases headSame : head.2 = key
        · simpa only [atKey, List.filter_cons, beq_iff_eq, headSame, same, ite_true, ite_false] using
            congrArg (List.cons head) tailEq
        · simpa only [atKey, List.filter_cons, beq_iff_eq, headSame, same, ite_false] using tailEq

theorem sort_stable (key : Nat) (entries : List Entry) : atKey key (sort entries) = atKey key entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
    rw [sort, insert_at_key, ih]
    by_cases same : head.2 = key <;> simp [atKey, same]

theorem yun_product_perm {left right : List Entry} (permutation : left.Perm right) : yunProduct left = yunProduct right := by
  induction permutation with
  | nil => rfl
  | cons entry _ ih => simp only [yunProduct, ih]
  | swap first second rest => simp only [yunProduct]; ring
  | trans _ _ first second => exact first.trans second

theorem sort_product (entries : List Entry) : yunProduct (sort entries) = yunProduct entries := yun_product_perm (sort_perm entries)

def insertComparisons (entry : Entry) : List Entry → Nat
  | [] => 0
  | head :: rest => if entry.2 ≤ head.2 then 1 else insertComparisons entry rest + 1

theorem insert_comparisons_bound (entry : Entry) (entries : List Entry) : insertComparisons entry entries ≤ entries.length := by
  induction entries with
  | nil => exact Nat.le_refl 0
  | cons head rest ih =>
    simp only [insertComparisons, List.length_cons]
    split <;> omega

def comparisons : List Entry → Nat
  | [] => 0
  | head :: rest => comparisons rest + insertComparisons head (sort rest)

theorem sort_comparisons_bound (entries : List Entry) : comparisons entries ≤ entries.length ^ 2 := by
  induction entries with
  | nil => exact Nat.le_refl 0
  | cons head rest ih =>
    have inserted := insert_comparisons_bound head (sort rest)
    rw [sort_length] at inserted
    simp only [comparisons, List.length_cons]
    nlinarith

end Cryptopals.StableMultiplicitySort63
