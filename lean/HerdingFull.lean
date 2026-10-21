import Solution7_54
import JouxConcrete52Core

set_option autoImplicit false

namespace Cryptopals.HerdingFull

open Cryptopals.Joux

variable {State Block : Type}

/-- A saved edge includes its block and its parent state. -/
def edgeBlocks (edges : List (Block × State)) : List Block :=
  edges.map Prod.fst

def validPath (compress : State → Block → State) :
    State → List (Block × State) → Prop
  | _, [] => True
  | state, (block, parent) :: rest =>
      compress state block = parent ∧ validPath compress parent rest

def pathRoot (state : State) : List (Block × State) → State
  | [] => state
  | (_, parent) :: rest => pathRoot parent rest

theorem path_reaches_root (compress : State → Block → State)
    (leaf : State) (edges : List (Block × State))
    (valid : validPath compress leaf edges) :
    iterate compress leaf (edgeBlocks edges) = pathRoot leaf edges := by
  induction edges generalizing leaf with
  | nil => rfl
  | cons edge rest ih =>
      cases edge with
      | mk block parent =>
          obtain ⟨edgeValid, restValid⟩ := valid
          simp only [edgeBlocks, List.map_cons, iterate, List.foldl_cons,
            pathRoot]
          rw [edgeValid]
          exact ih parent restValid

theorem path_block_count (edges : List (Block × State)) :
    (edgeBlocks edges).length = edges.length := by
  simp [edgeBlocks]

/-- After revealing a later revealedPrefix, the bridge enters one leaf and its saved
    edges reach the root. The prepublished padding uses the final length. -/
theorem revealed_matches_commitment
    (compress : State → Block → State) (pad : Nat → List Block)
    (initial leaf root : State) (revealedPrefix : List Block)
    (bridge : Block) (edges : List (Block × State)) (totalBlocks : Nat)
    (bridgeHit : compress (iterate compress initial revealedPrefix) bridge = leaf)
    (pathValid : validPath compress leaf edges)
    (rootExact : pathRoot leaf edges = root)
    (totalLength : revealedPrefix.length + 1 + edges.length = totalBlocks) :
    iterate compress initial
      ((revealedPrefix ++ [bridge] ++ edgeBlocks edges) ++
        pad (revealedPrefix ++ [bridge] ++ edgeBlocks edges).length) =
      iterate compress root (pad totalBlocks) := by
  have pathState : iterate compress leaf (edgeBlocks edges) = root :=
    (path_reaches_root compress leaf edges pathValid).trans rootExact
  have wholeState :
      iterate compress initial (revealedPrefix ++ [bridge] ++ edgeBlocks edges) = root := by
    simpa only [List.append_assoc, List.cons_append, List.nil_append] using
      Cryptopals.Herding.bridge_and_path_reach_commitment
        compress initial leaf root revealedPrefix (edgeBlocks edges) bridge bridgeHit pathState
  have lengthExact :
      (revealedPrefix ++ [bridge] ++ edgeBlocks edges).length = totalBlocks := by
    simp only [List.length_append, List.length_cons, List.length_nil, path_block_count]
    omega
  rw [lengthExact, iterate_append, wholeState]

theorem revealed_length (revealedPrefix : List Block) (bridge : Block)
    (edges : List (Block × State)) (totalBlocks : Nat)
    (totalLength : revealedPrefix.length + 1 + edges.length = totalBlocks) :
    (revealedPrefix ++ [bridge] ++ edgeBlocks edges).length = totalBlocks := by
  simp only [List.length_append, List.length_cons, List.length_nil, path_block_count]
  omega

/-- Concrete final compression of the official 41-block demonstration. -/
theorem published_commitment :
    Cryptopals.JouxConcrete.compress2 (0x98, 0xdb)
      (Cryptopals.AES128.fromHex "80000000000000000000000000001480") =
        (0x45, 0x0c) := by decide +kernel

end Cryptopals.HerdingFull
