import MD4VerifierControlWork55
import Solution4_30

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.MD4DigestWork55

open MD4StepWork55 MerkleDamgard FixedXor

def rounds (state : MD4.State) (block : Block) : Report MD4.State :=
  MD4StepLoops55.fold (fun current index =>
    ⟨MD4.roundStep current (index / 16) (index % 16) (words false block), 1, 0⟩)
    state (List.range 48)

theorem rounds_result (state : MD4.State) (block : Block) :
    (rounds state block).value = (List.range 48).foldl
      (fun current index => MD4.roundStep current (index / 16) (index % 16) (words false block)) state :=
  MD4StepLoops55.fold_result _ _ (by intros; rfl) _ _

theorem rounds_forward (state : MD4.State) (block : Block) :
    (rounds state block).forward ≤ 48 := by
  have bound := MD4StepLoops55.fold_forward
    (fun current index => (⟨MD4.roundStep current (index / 16) (index % 16) (words false block), 1, 0⟩ : Report MD4.State))
    (fun _ => 1) (by intros; exact Nat.le_refl _) state (List.range 48)
  simpa only [rounds, List.map_const', List.length_range, MD4VerifierControlWork55.sum_replicate, Nat.mul_one] using bound

theorem rounds_inverse (state : MD4.State) (block : Block) :
    (rounds state block).inverse ≤ 0 := by
  have bound := MD4StepLoops55.fold_inverse
    (fun current index => (⟨MD4.roundStep current (index / 16) (index % 16) (words false block), 1, 0⟩ : Report MD4.State))
    (fun _ => 0) (by intros; exact Nat.le_refl _) state (List.range 48)
  simpa only [rounds, List.map_const', MD4VerifierControlWork55.sum_replicate, Nat.mul_zero] using bound

def compress (state : MD4.State) (block : Block) : Report MD4.State :=
  let after := rounds state block
  ⟨state.zipWith (· + ·) after.value, after.forward, after.inverse⟩

theorem compress_result (state : MD4.State) (block : Block) :
    (compress state block).value = MD4.compress state block := by
  simp only [compress, rounds_result, MD4.compress]

theorem compress_forward (state : MD4.State) (block : Block) :
    (compress state block).forward ≤ 48 := rounds_forward _ _

theorem compress_inverse (state : MD4.State) (block : Block) :
    (compress state block).inverse ≤ 0 := rounds_inverse _ _

def process (state : MD4.State) (input : List Block) : Report MD4.State :=
  MD4StepLoops55.fold compress state input

theorem process_result (state : MD4.State) (input : List Block) :
    (process state input).value = MerkleDamgard.process MD4.compress state input :=
  MD4StepLoops55.fold_result _ _ compress_result _ _

theorem process_forward (state : MD4.State) (input : List Block) :
    (process state input).forward ≤ input.length * 48 := by
  have bound := MD4StepLoops55.fold_forward compress (fun _ => 48) compress_forward state input
  simpa only [process, List.map_const', MD4VerifierControlWork55.sum_replicate] using bound

theorem process_inverse (state : MD4.State) (input : List Block) :
    (process state input).inverse ≤ 0 := by
  have bound := MD4StepLoops55.fold_inverse compress (fun _ => 0) compress_inverse state input
  simpa only [process, List.map_const', MD4VerifierControlWork55.sum_replicate, Nat.mul_zero] using bound

theorem padded_block_count (message : List Byte) :
    (paddedBlocks false message).length = (message.length + (9 + zeroCount message.length)) / 64 := by
  simp only [paddedBlocks, blocks, List.length_map, List.length_range, List.length_append, glue_length]

theorem block_padding_count (message : Block) : (paddedBlocks false message.toList).length = 2 := by
  rw [padded_block_count]
  simp only [Vector.length_toList, zeroCount]

def digest (message : List Byte) : Report MD4.State :=
  process MD4.initial (paddedBlocks false message)

theorem digest_result (message : List Byte) : (digest message).value = MD4.digest message :=
  process_result _ _

theorem digest_forward (message : List Byte) :
    (digest message).forward ≤ ((message.length + (9 + zeroCount message.length)) / 64) * 48 := by
  have bound := process_forward MD4.initial (paddedBlocks false message)
  rwa [padded_block_count] at bound

theorem digest_inverse (message : List Byte) : (digest message).inverse ≤ 0 := process_inverse _ _

theorem block_digest_forward (message : Block) : (digest message.toList).forward ≤ 96 := by
  have bound := process_forward MD4.initial (paddedBlocks false message.toList)
  simpa only [digest, block_padding_count] using bound

end Cryptopals.MD4DigestWork55
