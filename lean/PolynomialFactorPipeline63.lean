import SquareFreeSource63
import DdfCachedLoop63
import EdfSource63
import GF128WordFullFactorization

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Computed source square-free layers, optimized cached DDF, and source EDF.
The actual layer multiplicity is attached to every returned irreducible leaf.
Final host ordering and public input normalization are separate endpoints. -/
namespace Cryptopals.PolynomialFactorPipeline63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordEDF GF128WordSquareFree
open GF128WordFullFactorization

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField
abbrev DegreeEntry := DdfCachedLoop63.Entry
abbrev Layer := SquareFreeSource63.Entry

def bucket (entry : DegreeEntry) (classified : DdfCachedLoop63.Classified entry) : EDFBucket where
  value := entry.1
  degree := entry.2
  nonempty := trimWords_nonempty_of_denote_nonzero _ classified.1.ne_zero
  canonical := classified.2.2.1
  monic := classified.1
  squarefree := classified.2.1
  degreePositive := classified.2.2.2.2.1
  positiveDegree := (PolynomialWordCanonical.monic_nonunit_iff_degree _ classified.2.2.1 classified.1).mp classified.2.2.2.1
  irreducibleDegree := classified.2.2.2.2.2

def bucketsRun : (entries : List DegreeEntry) →
    (∀ entry ∈ entries, DdfCachedLoop63.Classified entry) → List EDFBucket
  | [], _ => []
  | entry :: rest, classified =>
      (EdfSource63.run (bucket entry (classified entry List.mem_cons_self))).leaves ++
        bucketsRun rest (fun later member => classified later (List.mem_cons_of_mem _ member))

theorem buckets_product (entries : List DegreeEntry) (classified : ∀ entry ∈ entries, DdfCachedLoop63.Classified entry) :
    bucketProduct (bucketsRun entries classified) = DdfCachedLoop63.product entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
    rw [bucketsRun, bucketProduct_append, EdfSource63.run_product, ih]
    rfl

theorem buckets_irreducible (entries : List DegreeEntry) (classified : ∀ entry ∈ entries, DdfCachedLoop63.Classified entry) :
    ∀ leaf ∈ bucketsRun entries classified, Irreducible (denote leaf.value) := by
  induction entries with
  | nil => simp only [bucketsRun, List.not_mem_nil, false_implies, implies_true]
  | cons entry rest ih =>
    intro leaf member
    rw [bucketsRun] at member
    rcases List.mem_append.mp member with first | later
    · exact EdfSource63.run_irreducible _ leaf first
    · exact ih _ leaf later

def squarefreeRun (input : SquareFreeSource63.Input) (squarefree : Squarefree (denote input.value)) : List EDFBucket :=
  let state := DdfCachedState63.initial input.value input.nonempty input.monic squarefree input.canonical
  bucketsRun (DdfCachedLoop63.factorDegrees state) (DdfCachedLoop63.total_classified state)

theorem squarefree_product (input : SquareFreeSource63.Input) (squarefree : Squarefree (denote input.value)) :
    bucketProduct (squarefreeRun input squarefree) = denote input.value := by
  rw [squarefreeRun, buckets_product, DdfCachedLoop63.total_reconstruction]
  rfl

theorem squarefree_irreducible (input : SquareFreeSource63.Input) (squarefree : Squarefree (denote input.value)) :
    ∀ leaf ∈ squarefreeRun input squarefree, Irreducible (denote leaf.value) := buckets_irreducible _ _

theorem bucket_member_divides (leaves : List EDFBucket) (leaf : EDFBucket) (member : leaf ∈ leaves) :
    denote leaf.value ∣ bucketProduct leaves := by
  induction leaves with
  | nil => cases member
  | cons head rest ih =>
    rcases List.mem_cons.mp member with same | later
    · subst leaf; exact dvd_mul_right _ _
    · exact (ih later).trans (dvd_mul_left _ _)

def layerInput (entry : Layer) (good : SquareFreeSource63.Good entry) : SquareFreeSource63.Input where
  value := entry.1
  nonempty := trimWords_nonempty_of_denote_nonzero _ good.1.ne_zero
  canonical := good.2.1
  monic := good.1

def layersRun : (entries : List Layer) → (∀ entry ∈ entries, SquareFreeSource63.Good entry) → List (EDFBucket × Nat)
  | [], _ => []
  | entry :: rest, good =>
      let currentGood := good entry List.mem_cons_self
      (squarefreeRun (layerInput entry currentGood) currentGood.2.2.1).map (fun leaf => (leaf, entry.2)) ++
        layersRun rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem layers_product (entries : List Layer) (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    factorProduct (layersRun entries good) = yunProduct entries := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
    rw [layersRun, factorProduct_append, factorProduct_map]
    have current := squarefree_product (layerInput entry (good entry List.mem_cons_self))
      (good entry List.mem_cons_self).2.2.1
    rw [current, ih]
    rfl

theorem layers_irreducible (entries : List Layer) (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    ∀ factor ∈ layersRun entries good, Irreducible (denote factor.1.value) ∧ 0 < factor.2 := by
  induction entries with
  | nil => simp only [layersRun, List.not_mem_nil, false_implies, implies_true]
  | cons entry rest ih =>
    intro factor member
    rw [layersRun] at member
    rcases List.mem_append.mp member with first | later
    · obtain ⟨leaf, leafMember, same⟩ := List.mem_map.mp first
      subst factor
      exact ⟨squarefree_irreducible _ _ leaf leafMember, (good entry List.mem_cons_self).2.2.2.2⟩
    · exact ih _ factor later

def monicRun (input : SquareFreeSource63.Input) : List (EDFBucket × Nat) :=
  layersRun (SquareFreeSource63.run input).entries (SquareFreeSource63.run_good input)

theorem monic_product (input : SquareFreeSource63.Input) : factorProduct (monicRun input) = denote input.value := by
  rw [monicRun, layers_product, SquareFreeSource63.run_product]

theorem monic_irreducible (input : SquareFreeSource63.Input) :
    ∀ factor ∈ monicRun input, Irreducible (denote factor.1.value) ∧ 0 < factor.2 := layers_irreducible _ _

theorem layers_multiplicity_origin (entries : List Layer) (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (factor : EDFBucket × Nat) (member : factor ∈ layersRun entries good) :
    ∃ layer ∈ entries, factor.2 = layer.2 ∧ denote factor.1.value ∣ denote layer.1 := by
  induction entries with
  | nil => cases member
  | cons entry rest ih =>
    rw [layersRun] at member
    rcases List.mem_append.mp member with first | later
    · obtain ⟨leaf, leafMember, same⟩ := List.mem_map.mp first
      subst factor
      refine ⟨entry, List.mem_cons_self, rfl, ?_⟩
      have divides := bucket_member_divides _ leaf leafMember
      simpa only [squarefree_product, layerInput] using divides
    · obtain ⟨layer, layerMember, same, divides⟩ := ih _ later
      exact ⟨layer, List.mem_cons_of_mem _ layerMember, same, divides⟩

theorem monic_multiplicity_origin (input : SquareFreeSource63.Input) (factor : EDFBucket × Nat) (member : factor ∈ monicRun input) :
    ∃ layer ∈ (SquareFreeSource63.run input).entries, factor.2 = layer.2 ∧ denote factor.1.value ∣ denote layer.1 :=
  layers_multiplicity_origin _ _ factor member

theorem bucket_product_pairwise (leaves : List EDFBucket) (squarefree : Squarefree (bucketProduct leaves)) :
    leaves.Pairwise (fun left right => IsCoprime (denote left.value) (denote right.value)) := by
  induction leaves with
  | nil => exact List.Pairwise.nil
  | cons head rest ih =>
    have parts := squarefree_mul_iff.mp squarefree
    have coprime := isRelPrime_iff_isCoprime.mp parts.1
    apply List.pairwise_cons.mpr
    exact ⟨fun leaf member => coprime.of_isCoprime_of_dvd_right (bucket_member_divides rest leaf member), ih parts.2.2⟩

theorem squarefree_pairwise (input : SquareFreeSource63.Input) (squarefree : Squarefree (denote input.value)) :
    (squarefreeRun input squarefree).Pairwise (fun left right => IsCoprime (denote left.value) (denote right.value)) := by
  apply bucket_product_pairwise
  rw [squarefree_product]
  exact squarefree

theorem layers_pairwise (entries : List Layer) (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (coprime : entries.Pairwise (fun left right => IsCoprime (denote left.1) (denote right.1))) :
    (layersRun entries good).Pairwise (fun left right => IsCoprime (denote left.1.value) (denote right.1.value)) := by
  induction entries with
  | nil => exact List.Pairwise.nil
  | cons entry rest ih =>
    obtain ⟨headCoprime, restCoprime⟩ := List.pairwise_cons.mp coprime
    rw [layersRun]
    apply List.pairwise_append.mpr
    refine ⟨?_, ih _ restCoprime, ?_⟩
    · exact List.pairwise_map.mpr (squarefree_pairwise _ _)
    · intro first firstMember later laterMember
      obtain ⟨leaf, leafMember, same⟩ := List.mem_map.mp firstMember
      subst first
      have leafDivides := bucket_member_divides _ leaf leafMember
      have current := squarefree_product (layerInput entry (good entry List.mem_cons_self))
        (good entry List.mem_cons_self).2.2.1
      rw [current] at leafDivides
      obtain ⟨layer, layerMember, _, laterDivides⟩ := layers_multiplicity_origin _ _ later laterMember
      exact IsCoprime.mono leafDivides laterDivides (headCoprime layer layerMember)

theorem monic_pairwise (input : SquareFreeSource63.Input) :
    (monicRun input).Pairwise (fun left right => IsCoprime (denote left.1.value) (denote right.1.value)) :=
  layers_pairwise _ _ (SquareFreeSource63.run_pairwise_coprime input)

end Cryptopals.PolynomialFactorPipeline63
