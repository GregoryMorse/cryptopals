import Solution4_30
import Mathlib.Data.List.GetD

set_option autoImplicit false

namespace Cryptopals.MD4CollisionBridge55

open Cryptopals.MerkleDamgard

abbrev Block := Cryptopals.MerkleDamgard.Block

theorem blocks_of_single_block (block : Block) : blocks block.toList = [block] := by
  unfold blocks
  simp only [Vector.length_toList, Nat.reduceDiv, List.range_one, List.map_singleton]
  have reconstructed :
      (Vector.ofFn fun index : Fin 64 => block.toList.getD index.val 0) = block := by
    apply Vector.ext
    intro index within
    simp only [Vector.getElem_ofFn]
    rw [List.getD_eq_getElem block.toList 0 (by simpa using within)]
    rfl
  simpa only [Nat.zero_mul, Nat.zero_add] using congrArg (fun value : Block => [value]) reconstructed

def traceFinal (block : Block) : Cryptopals.MD4.State :=
  (List.range 48).foldl
    (fun state index => Cryptopals.MD4.roundStep state
      (index / 16) (index % 16) (words false block))
    Cryptopals.MD4.initial

theorem equal_trace_implies_equal_compression (left right : Block)
    (same : traceFinal left = traceFinal right) :
    Cryptopals.MD4.compress Cryptopals.MD4.initial left =
      Cryptopals.MD4.compress Cryptopals.MD4.initial right := by
  simpa only [Cryptopals.MD4.compress, traceFinal] using
    congrArg (Cryptopals.MD4.initial.zipWith (· + ·)) same

/-- Equal pre-padding MD4 states for aligned messages of the same length
    yield equal full digests, because their remaining padding blocks agree. -/
theorem aligned_equal_state_implies_equal_digest
    (left right : List Cryptopals.FixedXor.Byte)
    (aligned : left.length % 64 = 0)
    (sameLength : left.length = right.length)
    (same : process Cryptopals.MD4.compress Cryptopals.MD4.initial
        (blocks left) =
      process Cryptopals.MD4.compress Cryptopals.MD4.initial
        (blocks right)) :
    Cryptopals.MD4.digest left = Cryptopals.MD4.digest right := by
  unfold Cryptopals.MD4.digest paddedBlocks
  rw [blocks_append_aligned left (glue false left.length) aligned,
    blocks_append_aligned right (glue false right.length)
      (by omega),
    continue_blocks, continue_blocks, sameLength, same]

/-- Equal 48-step traces for two 64-byte blocks imply equal padded MD4 digests. -/
theorem equal_trace_implies_equal_digest
    (left right : Block)
    (same : traceFinal left = traceFinal right) :
    Cryptopals.MD4.digest left.toList =
      Cryptopals.MD4.digest right.toList := by
  apply aligned_equal_state_implies_equal_digest left.toList right.toList
    (by simp) (by simp)
  rw [blocks_of_single_block, blocks_of_single_block]
  simpa [process] using equal_trace_implies_equal_compression left right same

end Cryptopals.MD4CollisionBridge55
