import GCM65WordColumns
import Solution8_64

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! The fixed 17 editable ciphertext positions contribute exactly the
source Moore sum to the full message-plus-length GHASH polynomial. The
length-block coefficient is zero because the edit leaves length unchanged.
This is algebraic placement; the concrete byte-to-word packet refinement
remains separate. -/
namespace Cryptopals.GCM64SparsePacketPolynomial64

open Cryptopals.TruncatedGCM

variable {K : Type*} [CommRing K]

def sparseDelta (delta : Fin 17 → K)
    (block : Fin (messageBlocks + 1)) : K :=
  ∑ power : Fin 17,
    if block.val = editableBlockIndex power then delta power else 0

theorem sparse_delta_length_zero (delta : Fin 17 → K) :
    sparseDelta delta ⟨messageBlocks, by omega⟩ = 0 := by
  unfold sparseDelta
  apply Finset.sum_eq_zero
  intro power _
  have inside := editable_block_index_valid power
  simp [show messageBlocks ≠ editableBlockIndex power by omega]

def packetPolynomial (delta : Fin 17 → K) (h : K) : K :=
  ∑ block : Fin (messageBlocks + 1),
    sparseDelta delta block * h ^ (messageBlocks + 1 - block.val)

theorem packet_polynomial_eq_positions (delta : Fin 17 → K) (h : K) :
    packetPolynomial delta h =
      ∑ power : Fin 17,
        delta power * h ^ (messageBlocks + 1 - editableBlockIndex power) := by
  unfold packetPolynomial sparseDelta
  simp_rw [Finset.sum_mul]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro power _
  let selected : Fin (messageBlocks + 1) :=
    ⟨editableBlockIndex power, by
      have inside := editable_block_index_valid power
      omega⟩
  have term (block : Fin (messageBlocks + 1)) :
      (if block.val = editableBlockIndex power then delta power else 0) *
          h ^ (messageBlocks + 1 - block.val) =
        if block = selected then
          delta power * h ^ (messageBlocks + 1 - editableBlockIndex power)
        else 0 := by
    by_cases same : block = selected
    · subst block
      simp [selected]
    · have different : block.val ≠ editableBlockIndex power := by
        intro equal
        apply same
        exact Fin.ext equal
      simp [same, different]
  simp_rw [term]
  simp

theorem packet_polynomial_eq_tweak_effect [CharP K 2]
    (delta : Fin 17 → K) (h : K) :
    packetPolynomial delta h = tweakEffect delta h := by
  rw [packet_polynomial_eq_positions]
  exact tweakEffect_from_block_positions delta h

end Cryptopals.GCM64SparsePacketPolynomial64

namespace Cryptopals.GCM64SparsePacketPolynomial64

private local instance : CharP GF128Rabin.GCMField 2 :=
  charP_of_injective_algebraMap' (ZMod 2) 2

theorem source_word_map_eq_packet_polynomial
    (delta : Fin 17 → GF128Bit.Word) (h : GF128Bit.Word) :
    GF128Rabin.wordToField
      (GCMLengthExtension.sourceWordMap delta h) =
        packetPolynomial
          (fun power => GF128Rabin.wordToField (delta power))
          (GF128Rabin.wordToField h) := by
  rw [packet_polynomial_eq_tweak_effect,
    GCMLengthExtension.sourceWordMap_refines_field]
  unfold TruncatedGCM.tweakEffect
  rw [← List.sum_toFinset _ (List.nodup_finRange 17),
    List.toFinset_finRange]

end Cryptopals.GCM64SparsePacketPolynomial64
