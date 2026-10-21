import Solution7_52

/-! Herding follows a committed diamond path from a later chosen prefix. -/
namespace Cryptopals.Herding
open Cryptopals.Joux

theorem edge_preserves_parent (compress : State → Block → State)
    (left right parent : State) (leftBlock rightBlock : Block)
    (leftEdge : compress left leftBlock = parent)
    (rightEdge : compress right rightBlock = parent) :
    compress left leftBlock = compress right rightBlock := by
  rw [leftEdge, rightEdge]

theorem bridge_and_path_reach_commitment (compress : State → Block → State)
    (initial leaf root : State) (prefixBlocks path : List Block) (bridge : Block)
    (reachesLeaf : compress (iterate compress initial prefixBlocks) bridge = leaf)
    (pathRoot : iterate compress leaf path = root) :
    iterate compress initial (prefixBlocks ++ bridge :: path) = root := by
  rw [iterate_append]
  simp only [iterate, List.foldl_cons]
  unfold iterate at reachesLeaf pathRoot
  rw [reachesLeaf, pathRoot]

theorem depth_eight_leaf_count : 2^8 = 256 := by decide
theorem published_total_length : 32 + 1 + 8 = 41 := by decide

def run : IO Unit := IO.println "Herding: later prefix bridges to a committed diamond root"
end Cryptopals.Herding
