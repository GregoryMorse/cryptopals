import LllTraceArrayBridge62

set_option autoImplicit false

/-! Structural sparse emission and certified-acceptance introduction.
These lemmas avoid re-evaluating the rational computation when composing
independently checked numerical segments. -/
namespace Cryptopals.LllTableComposition62

theorem raw_append {m : Nat} (front back : List (LllIterationTrace62.Round m)) :
    (LllTraceVerification62.instructions (front ++ back)).map LllTraceArrayBridge62.raw =
      (LllTraceVerification62.instructions front).map LllTraceArrayBridge62.raw ++
        (LllTraceVerification62.instructions back).map LllTraceArrayBridge62.raw := by
  simp only [LllTraceVerification62.instructions, List.flatMap_append, List.map_append]

end Cryptopals.LllTableComposition62
