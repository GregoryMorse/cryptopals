import Rsa39PairDomination
import Rsa39KeyController

/-!
The actual source prime-pair complement of the certified good rectangle.
An opaque proof-carrying snapshot prevents kernel equality checking from
enumerating the enormous finite source filters. Its equality to those exact
filters is checked in the snapshot's constructor, without any new axiom.
-/

namespace Cryptopals.Rsa39CertifiedBadPairs

open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39PrimeBands
open Cryptopals.Rsa39PairPopulation
open Cryptopals.Rsa39SourcePairLaw
open Cryptopals.Rsa39PairDomination
open Cryptopals.Rsa39SourceLoops
open Cryptopals.Rsa39KeyController

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

private opaque snapshot :
    {sets : Finset Core × Finset Core × Finset Core × Finset (Core × Core) //
      sets.1 = primeCores ∧ sets.2.1 = upperQuarter ∧ sets.2.2.1 = upperThird ∧
      sets.2.2.2 = sourceRectangle} :=
  ⟨(primeCores, upperQuarter, upperThird, sourceRectangle), rfl, rfl, rfl, rfl⟩

private def goodSet : Finset Core := snapshot.val.1
private def quarterSet : Finset Core := snapshot.val.2.1
private def thirdSet : Finset Core := snapshot.val.2.2.1
private def rectangleSet : Finset (Core × Core) := snapshot.val.2.2.2

private theorem goodSet_eq : goodSet = primeCores := snapshot.property.1
private theorem quarterSet_eq : quarterSet = upperQuarter := snapshot.property.2.1
private theorem thirdSet_eq : thirdSet = upperThird := snapshot.property.2.2.1
private theorem rectangleSet_eq : rectangleSet = sourceRectangle := snapshot.property.2.2.2

private def n : Nat := goodSet.card
private def a : Nat := quarterSet.card
private def b : Nat := thirdSet.card
private def c : Nat := rectangleSet.card
private theorem n_eq : n = primeCores.card := congrArg Finset.card goodSet_eq
private theorem a_eq : a = upperQuarter.card := congrArg Finset.card quarterSet_eq
private theorem b_eq : b = upperThird.card := congrArg Finset.card thirdSet_eq
private theorem c_eq : c = sourceRectangle.card := congrArg Finset.card rectangleSet_eq

private theorem rectangle_subset : rectangleSet ⊆ goodSet.product goodSet := by
  rw [goodSet_eq, rectangleSet_eq]
  exact sourceRectangle_subset

private theorem rectangle_representation :
    rectangleSet = acceptedRectangle quarterSet thirdSet := by
  rw [rectangleSet_eq, quarterSet_eq, thirdSet_eq]
  rfl

private theorem quarter_subset : quarterSet ⊆ upperQuarter := by
  rw [quarterSet_eq]

private theorem third_subset : thirdSet ⊆ upperThird := by
  rw [thirdSet_eq]

noncomputable def certifiedBadPairs : Finset (Core × Core) := by
  classical
  exact goodSet.product goodSet \ rectangleSet

theorem certifiedBadPairs_members (pair : Core × Core) (hPair : pair ∈ certifiedBadPairs) :
    pair.1 ∈ primeCores ∧ pair.2 ∈ primeCores := by
  classical
  change pair ∈ goodSet.product goodSet \ rectangleSet at hPair
  have hProduct : pair ∈ goodSet.product goodSet := (Finset.mem_sdiff.mp hPair).1
  rw [Finset.product_eq_sprod] at hProduct
  have hMembers := Finset.mem_product.mp hProduct
  rw [goodSet_eq] at hMembers
  exact hMembers

theorem certifiedBadPairs_fraction (hPublished : PublishedThetaBound) :
    8 * certifiedBadPairs.card ≤ 5 * primeCores.card^2 := by
  classical
  have hPopulation : 3 * goodSet.card^2 ≤ 8 * rectangleSet.card := by
    exact source_rectangle_fraction hPublished n a b c n_eq a_eq b_eq c_eq
  have hBad := rejected_product_fraction goodSet rectangleSet rectangle_subset hPopulation
  change 8 * certifiedBadPairs.card ≤ 5 * goodSet.card^2 at hBad
  rw [← n_eq]
  exact hBad

theorem outside_rectangle_mem_bad (pair : Core × Core)
    (hFirst : pair.1 ∈ primeCores) (hSecond : pair.2 ∈ primeCores)
    (hOutside : pair ∉ sourceRectangle) : pair ∈ certifiedBadPairs := by
  classical
  change pair ∈ goodSet.product goodSet \ rectangleSet
  apply Finset.mem_sdiff.mpr
  constructor
  · rw [Finset.product_eq_sprod, Finset.mem_product, goodSet_eq]
    exact ⟨hFirst, hSecond⟩
  · rw [rectangleSet_eq]
    exact hOutside

theorem rejected_pair_mem_bad (firstWord secondWord : Nat)
    (hFirst : coreOfWord firstWord ∈ primeCores) (hSecond : coreOfWord secondWord ∈ primeCores)
    (hReject : pairReady firstWord secondWord ≠ true) :
    (coreOfWord firstWord, coreOfWord secondWord) ∈ certifiedBadPairs := by
  classical
  change (coreOfWord firstWord, coreOfWord secondWord) ∈ goodSet.product goodSet \ rectangleSet
  apply Finset.mem_sdiff.mpr
  constructor
  · rw [Finset.product_eq_sprod, Finset.mem_product, goodSet_eq]
    exact ⟨hFirst, hSecond⟩
  · intro hFrozen
    rw [rectangle_representation] at hFrozen
    have hGood := rectangle_pairGood quarterSet thirdSet quarter_subset third_subset
      (coreOfWord firstWord, coreOfWord secondWord) hFrozen
    exact hReject ((pairReady_eq_pairGood firstWord secondWord).mpr hGood)

end Cryptopals.Rsa39CertifiedBadPairs
