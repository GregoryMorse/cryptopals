import GCM64PairedSelector
import GCM64OptimizedSelection

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Convert the source's independent XOR-span selection into the exact
    indexed matrix rank checked by the Python and C# window certificates. -/
namespace Cryptopals.GCM64PairedRankCertificate

open Cryptopals.GCM64PairedSelector
open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64OptimizedSelection
open Cryptopals.PackedPivotRefinement

def selectedSignatures (takeCount : Nat) (pairs : List (Nat × Nat)) :
    List Nat :=
  ((pairedGreedy {0} pairs).take takeCount).map Prod.snd

theorem pairedGreedy_mem_original (sums : Finset Nat)
    (pairs : List (Nat × Nat)) (pair : Nat × Nat)
    (member : pair ∈ pairedGreedy sums pairs) : pair ∈ pairs := by
  induction pairs generalizing sums with
  | nil => simp [pairedGreedy] at member
  | cons head rest ih =>
      by_cases inside : head.2 ∈ sums
      · have tail : pair ∈ pairedGreedy sums rest := by
          simpa [pairedGreedy, inside] using member
        exact List.mem_cons_of_mem _ (ih sums tail)
      · have split : pair = head ∨
          pair ∈ pairedGreedy (packedStep sums head.2) rest := by
          simpa [pairedGreedy, inside] using member
        rcases split with rfl | tail
        · simp
        · exact List.mem_cons_of_mem _ (ih _ tail)

theorem selectedSignatures_nodup (takeCount : Nat)
    (pairs : List (Nat × Nat)) :
    (selectedSignatures takeCount pairs).Nodup := by
  have full := pairedGreedy_signatures_nodup {0} pairs (by simp)
  change List.Pairwise (fun left right => left ≠ right)
    (((pairedGreedy {0} pairs).take takeCount).map Prod.snd)
  simpa only [List.map_take] using
    (List.Pairwise.take (i := takeCount) full)

theorem selectedSignatures_bounded (bits takeCount : Nat)
    (pairs : List (Nat × Nat))
    (bounded : ∀ pair ∈ pairs, pair.2 < 2 ^ bits)
    (value : Nat) (member : value ∈ selectedSignatures takeCount pairs) :
    value < 2 ^ bits := by
  obtain ⟨pair, inSelected, rfl⟩ := List.mem_map.mp member
  have inFull : pair ∈ pairedGreedy {0} pairs :=
    List.mem_of_mem_take inSelected
  exact bounded pair (pairedGreedy_mem_original {0} pairs pair inFull)

theorem selectedSignatures_rank (bits takeCount : Nat)
    (pairs : List (Nat × Nat))
    (bounded : ∀ pair ∈ pairs, pair.2 < 2 ^ bits)
    (enough : takeCount ≤ (pairedGreedy {0} pairs).length) :
    (Cryptopals.CompleteBinaryController.result bits
      (selectedSignatures takeCount pairs).get).rank = takeCount := by
  let signatures := selectedSignatures takeCount pairs
  have nodup : signatures.Nodup :=
    selectedSignatures_nodup takeCount pairs
  have bound (index : Fin signatures.length) :
      signatures.get index < 2 ^ bits :=
    selectedSignatures_bounded bits takeCount pairs bounded
      (signatures.get index) (List.get_mem _ _)
  let unpacked : Fin signatures.length → Fin bits → ZMod 2 :=
    fun index => unpackBits bits (signatures.get index)
  have injective : Function.Injective unpacked := by
    intro left right same
    apply nodup.injective_get
    exact unpackBits_injective_bounded bits
      (signatures.get left) (signatures.get right)
      (bound left) (bound right) same
  have rangeEq : Set.range unpacked =
      ((signatures.toFinset.image (unpackBits bits)) :
        Set (Fin bits → ZMod 2)) := by
    ext value
    constructor
    · rintro ⟨index, rfl⟩
      exact Finset.mem_image.mpr
        ⟨signatures.get index, List.mem_toFinset.mpr (List.get_mem _ _), rfl⟩
    · intro member
      obtain ⟨signature, inList, rfl⟩ := Finset.mem_image.mp member
      obtain ⟨index, rfl⟩ := List.mem_iff_get.mp
        (List.mem_toFinset.mp inList)
      exact ⟨index, rfl⟩
  have independentSet := pairedGreedy_prefix_independent bits takeCount
    pairs bounded
  have independent : LinearIndependent (ZMod 2) unpacked := by
    apply (linearIndepOn_id_range_iff injective).mp
    rw [rangeEq]
    exact independentSet
  have matrixIndependent : LinearIndependent (ZMod 2)
      (Cryptopals.PackedPivotRefinement.unpackMatrix
        bits signatures.get) := by
    exact independent
  have rank := (computed_independent_iff bits signatures.get).mp
    matrixIndependent
  have size : signatures.length = takeCount := by
    simp [signatures, selectedSignatures, List.length_take,
      Nat.min_eq_left enough]
  exact rank.trans size

end Cryptopals.GCM64PairedRankCertificate
