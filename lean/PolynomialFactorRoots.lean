import Mathlib.Algebra.Polynomial.Roots

set_option autoImplicit false

/-! Read roots with their multiplicities from a complete factorization over a
field. The readout keeps multiplicities compressed and visits each factor once. -/
namespace Cryptopals.PolynomialFactorRoots

open Polynomial

variable {F : Type*} [Field F]

noncomputable def product (factors : List (F[X] × ℕ)) : F[X] :=
  (factors.map fun (factor, exponent) => factor ^ exponent).prod

def linearRoot (factor : F[X]) : Option F :=
  if factor.natDegree = 1 then some (-factor.coeff 0) else none

def entries (factors : List (F[X] × ℕ)) : List (F × ℕ) :=
  factors.filterMap fun (factor, exponent) =>
    (linearRoot factor).map fun root => (root, exponent)

def expand : List (F × ℕ) → Multiset F
  | [] => 0
  | (root, exponent) :: rest => exponent • ({root} : Multiset F) + expand rest

theorem linear_root_some {factor : F[X]} {root : F} (monic : factor.Monic)
    (found : linearRoot factor = some root) : factor = X - C root := by
  by_cases degree : factor.natDegree = 1
  · simp [linearRoot, degree] at found
    rw [← found, map_neg, sub_neg_eq_add]
    exact monic.eq_X_add_C degree
  · simp [linearRoot, degree] at found

theorem product_ne_zero (factors : List (F[X] × ℕ))
    (irreducible : ∀ entry ∈ factors, Irreducible entry.1) : product factors ≠ 0 := by
  induction factors with
  | nil => simp [product]
  | cons entry rest ih =>
    simp only [product, List.map_cons, List.prod_cons] at ⊢
    exact mul_ne_zero (pow_ne_zero _ (irreducible entry (by simp)).ne_zero)
      (ih fun other member => irreducible other (by simp [member]))

theorem product_roots (factors : List (F[X] × ℕ))
    (monic : ∀ entry ∈ factors, entry.1.Monic)
    (irreducible : ∀ entry ∈ factors, Irreducible entry.1) :
    (product factors).roots = expand (entries factors) := by
  induction factors with
  | nil => simp [product, entries, expand]
  | cons entry rest ih =>
    obtain ⟨factor, exponent⟩ := entry
    have headIrreducible := irreducible (factor, exponent) (by simp)
    have tailIrreducible : ∀ entry ∈ rest, Irreducible entry.1 :=
      fun entry member => irreducible entry (by simp [member])
    have tailMonic : ∀ entry ∈ rest, entry.1.Monic :=
      fun entry member => monic entry (by simp [member])
    have nonzero : factor ^ exponent * product rest ≠ 0 :=
      mul_ne_zero (pow_ne_zero _ headIrreducible.ne_zero) (product_ne_zero rest tailIrreducible)
    change (factor ^ exponent * product rest).roots = _
    rw [roots_mul nonzero, roots_pow, ih tailMonic tailIrreducible]
    by_cases degree : factor.natDegree = 1
    · have found : linearRoot factor = some (-factor.coeff 0) := by simp [linearRoot, degree]
      have linear := linear_root_some (monic (factor, exponent) (by simp)) found
      rw [show factor.roots = {-factor.coeff 0} by
        exact congrArg Polynomial.roots linear |>.trans (roots_X_sub_C _)]
      simp [entries, found, expand]
    · rw [roots_eq_zero_of_irreducible_of_natDegree_ne_one headIrreducible degree]
      simp [entries, linearRoot, degree]

theorem factorization_roots (value : F[X]) (leading : F) (factors : List (F[X] × ℕ))
    (leadingNonzero : leading ≠ 0) (reconstruction : value = C leading * product factors)
    (monic : ∀ entry ∈ factors, entry.1.Monic)
    (irreducible : ∀ entry ∈ factors, Irreducible entry.1) :
    value.roots = expand (entries factors) := by
  rw [reconstruction, roots_C_mul _ leadingNonzero, product_roots factors monic irreducible]

omit [Field F] in
theorem mem_expand {root : F} (roots : List (F × ℕ)) :
    root ∈ expand roots ↔ ∃ exponent, (root, exponent) ∈ roots ∧ 0 < exponent := by
  classical
  induction roots with
  | nil => simp [expand]
  | cons entry rest ih =>
    obtain ⟨head, count⟩ := entry
    simp only [expand, Multiset.mem_add, Multiset.mem_nsmul, Multiset.mem_singleton, ih,
      List.mem_cons, Prod.mk.injEq]
    constructor
    · rintro (⟨nonzero, rfl⟩ | ⟨exponent, member, positive⟩)
      · exact ⟨count, Or.inl ⟨rfl, rfl⟩, Nat.pos_of_ne_zero nonzero⟩
      · exact ⟨exponent, Or.inr member, positive⟩
    · rintro ⟨exponent, ⟨rfl, rfl⟩ | member, positive⟩
      · exact Or.inl ⟨Nat.ne_of_gt positive, rfl⟩
      · exact Or.inr ⟨exponent, member, positive⟩

theorem factorization_root_iff {value : F[X]} {leading : F} {factors : List (F[X] × ℕ)}
    (leadingNonzero : leading ≠ 0) (reconstruction : value = C leading * product factors)
    (monic : ∀ entry ∈ factors, entry.1.Monic)
    (irreducible : ∀ entry ∈ factors, Irreducible entry.1) (root : F) :
    value.IsRoot root ↔ ∃ exponent, (root, exponent) ∈ entries factors ∧ 0 < exponent := by
  have nonzero : value ≠ 0 := by
    rw [reconstruction]
    exact mul_ne_zero (C_ne_zero.mpr leadingNonzero) (product_ne_zero factors irreducible)
  rw [← mem_roots nonzero, factorization_roots value leading factors leadingNonzero reconstruction monic irreducible,
    mem_expand]

theorem entries_length_le (factors : List (F[X] × ℕ)) :
    (entries factors).length ≤ factors.length :=
  List.length_filterMap_le _ _

theorem entries_nodup (factors : List (F[X] × ℕ))
    (monic : ∀ entry ∈ factors, entry.1.Monic)
    (coprime : factors.Pairwise fun left right => IsCoprime left.1 right.1) :
    ((entries factors).map Prod.fst).Nodup := by
  induction factors with
  | nil => simp [entries]
  | cons entry rest ih =>
    obtain ⟨factor, exponent⟩ := entry
    obtain ⟨headCoprime, tailCoprime⟩ := List.pairwise_cons.mp coprime
    have tailMonic : ∀ entry ∈ rest, entry.1.Monic :=
      fun entry member => monic entry (by simp [member])
    cases found : linearRoot factor with
    | none => simpa [entries, found] using ih tailMonic tailCoprime
    | some root =>
      simp only [entries, List.filterMap_cons, found, Option.map_some, List.map_cons,
        List.nodup_cons]
      refine ⟨?_, ih tailMonic tailCoprime⟩
      intro repeated
      obtain ⟨candidate, occurs, same⟩ := List.mem_map.mp repeated
      obtain ⟨⟨other, count⟩, member, readout⟩ := List.mem_filterMap.mp occurs
      cases readOther : linearRoot other with
      | none => simp [readOther] at readout
      | some otherRoot =>
        simp only [readOther, Option.map_some, Option.some.injEq] at readout
        subst candidate
        change otherRoot = root at same
        subst otherRoot
        have pair := headCoprime (other, count) member
        change IsCoprime factor other at pair
        have headLinear : factor = X - C root :=
          linear_root_some (monic (factor, exponent) (by simp)) found
        have otherLinear : other = X - C root :=
          linear_root_some (tailMonic (other, count) member) readOther
        rw [headLinear, otherLinear] at pair
        exact not_isUnit_X_sub_C root (isCoprime_self.mp pair)

omit [Field F] in
theorem count_expand [DecidableEq F] (roots : List (F × ℕ))
    (unique : (roots.map Prod.fst).Nodup) {root : F} {exponent : ℕ}
    (member : (root, exponent) ∈ roots) : (expand roots).count root = exponent := by
  induction roots with
  | nil => simp at member
  | cons entry rest ih =>
    obtain ⟨head, count⟩ := entry
    have distinct := List.nodup_cons.mp unique
    rcases List.mem_cons.mp member with equal | tailMember
    · cases equal
      have absent : root ∉ expand rest := by
        intro present
        obtain ⟨other, occurs, _⟩ := (mem_expand rest).mp present
        exact distinct.1 (List.mem_map.mpr ⟨(root, other), occurs, rfl⟩)
      simp [expand, Multiset.count_eq_zero.mpr absent]
    · have different : root ≠ head := by
        intro same
        exact distinct.1 (List.mem_map.mpr ⟨(root, exponent), tailMember, same⟩)
      simp [expand, different, ih distinct.2 tailMember]

theorem entry_multiplicity {value : F[X]} {leading : F} {factors : List (F[X] × ℕ)}
    (leadingNonzero : leading ≠ 0) (reconstruction : value = C leading * product factors)
    (monic : ∀ entry ∈ factors, entry.1.Monic)
    (irreducible : ∀ entry ∈ factors, Irreducible entry.1)
    (coprime : factors.Pairwise fun left right => IsCoprime left.1 right.1)
    {root : F} {exponent : ℕ} (member : (root, exponent) ∈ entries factors) :
    rootMultiplicity root value = exponent := by
  classical
  rw [← count_roots, factorization_roots value leading factors leadingNonzero reconstruction monic irreducible]
  exact count_expand _ (entries_nodup factors monic coprime) member

end Cryptopals.PolynomialFactorRoots
