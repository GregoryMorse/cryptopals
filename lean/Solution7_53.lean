import Solution7_52

/-! Expandable messages preserve state while selecting every length in a contiguous range. -/
namespace Cryptopals.ExpandableMessage
open Cryptopals.Joux

theorem choose_short_or_long (compress : State → Block → State) (state : State)
    (short long : List Block) (choice : Bool)
    (same : iterate compress state short = iterate compress state long) :
    (if choice then iterate compress state long else iterate compress state short) =
      iterate compress state short := by
  cases choice <;> simp [same]

theorem bridge_then_shared_suffix (compress : State → Block → State) (initial : State)
    (forgedPrefix targetPrefix suffix : List Block)
    (bridge : iterate compress initial forgedPrefix = iterate compress initial targetPrefix) :
    iterate compress initial (forgedPrefix ++ suffix) =
      iterate compress initial (targetPrefix ++ suffix) := by
  rw [iterate_append, iterate_append, bridge]

theorem eight_level_length_range : 8 + (2^8 - 1) = 263 := by decide
theorem selected_prefix_accounting (bridgeIndex : Nat) (inside : 8 < bridgeIndex) :
    (bridgeIndex - 1) + 1 = bridgeIndex := by omega

def run : IO Unit := IO.println "Expandable message: equal-state lengths splice into a target chain"
end Cryptopals.ExpandableMessage
