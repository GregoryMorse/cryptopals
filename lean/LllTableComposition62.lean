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

theorem accepted_iteration_count {m n : Nat} (state target : LllReductionState62.State m n)
    (index iterations : Nat) (records : List (LllIterationTrace62.Round m))
    (execution : LllTermination62.Execution state index target iterations)
    (accepted : (LllTraceVerification62.check state index records).isSome = true) :
    iterations = records.length := by
  cases checked : LllTraceVerification62.check state index records with
  | none => simp only [checked, Option.isSome_none, Bool.false_eq_true] at accepted
  | some result =>
    have sound := LllTraceVerification62.check_sound state index records result checked
    have same := LllTraceVerification62.execution_unique sound.1 execution
    exact same.2.symm.trans sound.2.1

end Cryptopals.LllTableComposition62
