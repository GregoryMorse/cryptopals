import Std

/-! Joux's construction: each equal-state pair doubles a Merkle--Damgard multicollision. -/
namespace Cryptopals.Joux

def iterate (compress : State → Block → State) (state : State) (blocks : List Block) : State :=
  blocks.foldl compress state

theorem iterate_append (compress : State → Block → State) (state : State)
    (left right : List Block) :
    iterate compress state (left ++ right) =
      iterate compress (iterate compress state left) right := by
  exact List.foldl_append

theorem append_equal_state_pair (compress : State → Block → State) (state : State)
    (prefixLeft prefixRight : List Block) (left right : Block)
    (prefixesMeet : iterate compress state prefixLeft = iterate compress state prefixRight)
    (pairMeets : compress (iterate compress state prefixLeft) left =
      compress (iterate compress state prefixLeft) right) :
    iterate compress state (prefixLeft ++ [left]) =
      iterate compress state (prefixRight ++ [right]) := by
  unfold iterate at prefixesMeet pairMeets
  rw [iterate_append, iterate_append]
  simp only [iterate, List.foldl_cons, List.foldl_nil]
  rw [← prefixesMeet]
  exact pairMeets

theorem nine_levels_count : 2^9 = 512 := by decide
theorem cascade_pigeonhole_threshold : 2^17 > 2^16 := by decide

def run : IO Unit := IO.println "Joux: equal-state pairs double the multicollision at each level"
end Cryptopals.Joux
