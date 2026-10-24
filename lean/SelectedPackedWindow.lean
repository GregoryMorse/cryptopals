import PackedBinaryIndependence
import GCM64PairedSelector
import GCM64HostGrayAccumulator

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! The finite paired subset-XOR selector returns vectors, not just a set
of signatures. These theorems retain that exact pairing through the first
17 outputs, integer packing and the running Gray accumulator. All predicates
are arbitrary binary linear maps. -/
namespace Cryptopals.SelectedPackedWindow

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64PairedSelector
open Cryptopals.GCM64GrayScan
open Cryptopals.PackedBinaryIndependence
open Cryptopals.GCM64HostGrayAccumulator

def selectedPairs (pairs : List (Nat × Nat)) : List (Nat × Nat) :=
  (pairedGreedy {0} pairs).take 17

def pairAt (pairs : List (Nat × Nat)) (enough : (selectedPairs pairs).length = 17)
    (index : Fin 17) : Nat × Nat :=
  (selectedPairs pairs).get ⟨index.val, by rw [enough]; exact index.isLt⟩

def window (pairs : List (Nat × Nat)) (enough : (selectedPairs pairs).length = 17) :
    Fin 17 → Nat := fun index => (pairAt pairs enough index).1

theorem paired_mem (sums : Finset Nat) (pairs : List (Nat × Nat))
    (pair : Nat × Nat) (member : pair ∈ pairedGreedy sums pairs) :
    pair ∈ pairs := by
  induction pairs generalizing sums with
  | nil => simp [pairedGreedy] at member
  | cons head rest ih =>
      by_cases old : head.2 ∈ sums
      · have tail : pair ∈ pairedGreedy sums rest := by
          simpa only [pairedGreedy, old, ite_true] using member
        exact List.mem_cons_of_mem _ (ih sums tail)
      · simp only [pairedGreedy, old, ite_false, List.mem_cons] at member
        rcases member with rfl | tail
        · exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ (ih (packedStep sums head.2) tail)

theorem pairAt_mem (pairs : List (Nat × Nat))
    (enough : (selectedPairs pairs).length = 17) (index : Fin 17) :
    pairAt pairs enough index ∈ pairs := by
  apply paired_mem {0} pairs
  exact List.mem_of_mem_take (List.get_mem _ _)

theorem prefix_length (pairs : List (Nat × Nat))
    (enough : 17 ≤ (pairedGreedy {0} pairs).length) :
    (selectedPairs pairs).length = 17 := by
  simp only [selectedPairs, List.length_take, Nat.min_eq_left enough]

theorem window_bounded (pairs : List (Nat × Nat))
    (enough : (selectedPairs pairs).length = 17)
    (bounded : ∀ pair ∈ pairs, pair.1 < 2 ^ 2176) :
    ∀ index, window pairs enough index < 2 ^ 2176 := by
  intro index
  exact bounded _ (pairAt_mem pairs enough index)

theorem signatureAt_get (pairs : List (Nat × Nat))
    (enough : (selectedPairs pairs).length = 17) (index : Fin 17) :
    (pairAt pairs enough index).2 =
      ((selectedPairs pairs).map Prod.snd).get
        ⟨index.val, by simp only [List.length_map, enough]; exact index.isLt⟩ := by
  simp only [pairAt, List.get_eq_getElem, List.getElem_map]

theorem signatureAt_injective (pairs : List (Nat × Nat))
    (enough : (selectedPairs pairs).length = 17) :
    Function.Injective (fun index : Fin 17 => (pairAt pairs enough index).2) := by
  have nodup : ((selectedPairs pairs).map Prod.snd).Nodup := by
    have all := pairedGreedy_signatures_nodup {0} pairs (by simp)
    change List.Pairwise (fun left right => left ≠ right)
      ((selectedPairs pairs).map Prod.snd)
    simpa only [selectedPairs, List.map_take] using (List.Pairwise.take (i := 17) all)
  intro left right same
  dsimp only at same
  rw [signatureAt_get, signatureAt_get] at same
  have equal := nodup.injective_get same
  exact Fin.ext (congrArg
    (fun index : Fin ((selectedPairs pairs).map Prod.snd).length => index.val) equal)

theorem selected_signatures_independent (width : Nat)
    (pairs : List (Nat × Nat)) (enough : (selectedPairs pairs).length = 17)
    (bounded : ∀ pair ∈ pairs, pair.2 < 2 ^ width) :
    LinearIndependent (ZMod 2)
      (fun index : Fin 17 => unpackBits width (pairAt pairs enough index).2) := by
  let values : Fin 17 → Fin width → ZMod 2 :=
    fun index => unpackBits width (pairAt pairs enough index).2
  have injective : Function.Injective values := by
    intro left right same
    apply signatureAt_injective pairs enough
    exact unpackBits_injective_bounded width _ _
      (bounded _ (pairAt_mem pairs enough left))
      (bounded _ (pairAt_mem pairs enough right)) same
  apply (linearIndepOn_id_range_iff injective).mp
  apply (pairedGreedy_prefix_independent width 17 pairs bounded).mono
  rintro value ⟨index, rfl⟩
  apply Finset.mem_image.mpr
  refine ⟨(pairAt pairs enough index).2, ?_, rfl⟩
  apply List.mem_toFinset.mpr
  exact List.mem_map.mpr ⟨pairAt pairs enough index, List.get_mem _ _, rfl⟩

theorem window_signature_independent {width : Nat}
    (pairs : List (Nat × Nat)) (enough : (selectedPairs pairs).length = 17)
    (signature : BitVec 2176 → BitVec width)
    (paired : ∀ pair ∈ pairs,
      pair.2 = (signature (BitVec.ofNat 2176 pair.1)).toNat) :
    LinearIndependent (ZMod 2)
      (fun index => bits (signature
        (BitVec.ofNat 2176 (window pairs enough index)))) := by
  have bounded : ∀ pair ∈ pairs, pair.2 < 2 ^ width := by
    intro pair member
    rw [paired pair member]
    exact BitVec.isLt _
  have same :
      (fun index : Fin 17 => unpackBits width (pairAt pairs enough index).2) =
      (fun index => bits (signature
        (BitVec.ofNat 2176 (window pairs enough index)))) := by
    funext index
    rw [paired _ (pairAt_mem pairs enough index)]
    rfl
  rw [← same]
  exact selected_signatures_independent width pairs enough bounded

theorem window_signature_injective {width : Nat}
    (pairs : List (Nat × Nat)) (enough : (selectedPairs pairs).length = 17)
    (signature : BitVec 2176 → BitVec width)
    (paired : ∀ pair ∈ pairs,
      pair.2 = (signature (BitVec.ofNat 2176 pair.1)).toNat)
    (preservesXor : ∀ left right,
      signature (left ^^^ right) = signature left ^^^ signature right)
    (preservesZero : signature 0 = 0) :
    Function.Injective (fun selection : BitVec 17 =>
      signature (selectedTweak
        (fun index => BitVec.ofNat 2176 (window pairs enough index)) selection)) := by
  exact independent_signature_injective _ signature preservesXor preservesZero
    (window_signature_independent pairs enough signature paired)

theorem window_gray_coverage {width : Nat}
    (pairs : List (Nat × Nat)) (enough : (selectedPairs pairs).length = 17)
    (signature : BitVec 2176 → BitVec width)
    (paired : ∀ pair ∈ pairs,
      pair.2 = (signature (BitVec.ofNat 2176 pair.1)).toNat)
    (preservesXor : ∀ left right,
      signature (left ^^^ right) = signature left ^^^ signature right)
    (preservesZero : signature 0 = 0)
    (constraint : BitVec 2176 → BitVec 16)
    (constraintXor : ∀ left right,
      constraint (left ^^^ right) = constraint left ^^^ constraint right) :
    ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
      let selected := selectedTweak
        (fun choice => BitVec.ofNat 2176 (window pairs enough choice))
        (Cryptopals.GCMGray.encode (BitVec.ofNat 17 index))
      constraint selected = 0 ∧ signature selected ≠ 0 := by
  exact independent_window_gray_coverage _ constraint constraintXor
    signature preservesXor preservesZero
    (window_signature_independent pairs enough signature paired)

theorem window_accumulator_coverage {width : Nat}
    (pairs : List (Nat × Nat)) (enough : (selectedPairs pairs).length = 17)
    (bounded : ∀ pair ∈ pairs, pair.1 < 2 ^ 2176)
    (signature : BitVec 2176 → BitVec width)
    (paired : ∀ pair ∈ pairs,
      pair.2 = (signature (BitVec.ofNat 2176 pair.1)).toNat)
    (preservesXor : ∀ left right,
      signature (left ^^^ right) = signature left ^^^ signature right)
    (preservesZero : signature 0 = 0)
    (constraint : BitVec 2176 → BitVec 16)
    (constraintXor : ∀ left right,
      constraint (left ^^^ right) = constraint left ^^^ constraint right) :
    ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
      0 < hostNatTweak (window pairs enough) index ∧
      hostNatTweak (window pairs enough) index < 2 ^ 2176 ∧
      let selected := BitVec.ofNat 2176
        (hostNatTweak (window pairs enough) index)
      constraint selected = 0 ∧ signature selected ≠ 0 := by
  obtain ⟨index, positive, cap, zeroConstraint, distinguishable⟩ :=
    window_gray_coverage pairs enough signature paired preservesXor
      preservesZero constraint constraintXor
  have within : index < 2 ^ 17 := by omega
  have selected := host_nat_eq_selected (window pairs enough) index within
  change BitVec.ofNat 2176 (hostNatTweak (window pairs enough) index) =
    selectedTweak (fun choice => BitVec.ofNat 2176 (window pairs enough choice))
      (Cryptopals.GCMGray.encode (BitVec.ofNat 17 index)) at selected
  have nonzero : hostNatTweak (window pairs enough) index ≠ 0 := by
    intro zero
    apply distinguishable
    rw [← selected, zero]
    exact preservesZero
  refine ⟨index, positive, cap, Nat.pos_of_ne_zero nonzero,
    host_nat_bounded _ (window_bounded pairs enough bounded) index, ?_, ?_⟩
  · simpa only [selected] using zeroConstraint
  · simpa only [selected] using distinguishable

end Cryptopals.SelectedPackedWindow
