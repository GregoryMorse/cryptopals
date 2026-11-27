import GCM64MemoizedEffect64
import GCM64RetainedEdit

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000
set_option exponentiation.threshold 4096

/-! Compose the source-shaped memoized observation with the optimized
finite controller's retained final edit. Every prior cache history gives
the same Boolean answer on that edit. The concrete host controller and
packet-byte refinement are separate obligations. -/
namespace Cryptopals.GCM64MemoizedRecovery64

open GCM64MemoizedEffect64 GCM64PackedBoolean64
open GCM64RetainedEdit

abbrev HostHistory := List (BitVec 2176 × Bool)

def result (actual : GF128Bit.Word) : GCM64RetainedEdit.Result :=
  GCM64RetainedEdit.recover (packedObservation actual)

theorem result_exact_and_bounded (actual : GF128Bit.Word) :
    (result actual).report.answer = some actual ∧
    (result actual).report.queries ≤ 16646018 ∧
    (result actual).report.rounds ≤ 127 ∧
    (result actual).lastEdit ≠ 0 ∧
    (result actual).lastEdit < 2 ^ 2176 ∧
    packedObservation actual (result actual).lastEdit = true ∧
    GCM64RankRefinement.keyEffect (result actual).lastEdit
      (GF128Rabin.wordToField actual) = 0 := by
  have correct := packed_correct actual
  have valid := GCM64RetainedEdit.recover_valid_edit actual
    (packedObservation actual) correct
  have recovered : (result actual).report.answer = some actual := by
    simpa only [result] using
      (GCM64RetainedEdit.recover_correct actual _ correct)
  have queries : (result actual).report.queries ≤ 16646018 := by
    simpa only [result] using
      (GCM64RetainedEdit.recover_query_cap (packedObservation actual))
  have rounds : (result actual).report.rounds ≤ 127 := by
    simpa only [result] using
      (GCM64RetainedEdit.recover_round_cap (packedObservation actual))
  have edit : GCM64RetainedEdit.Valid (packedObservation actual)
      (result actual).lastEdit := by
    simpa only [result] using valid
  have effect : GCM64RankRefinement.keyEffect (result actual).lastEdit
      (GF128Rabin.wordToField actual) = 0 := by
    simpa only [result] using
      (GCM64RetainedEdit.recover_edit_zero_effect actual _ correct)
  exact ⟨recovered, queries, rounds, edit.1, edit.2.1, edit.2.2, effect⟩

private theorem final_edit_word (actual : GF128Bit.Word) :
    (BitVec.ofNat 2176 (result actual).lastEdit).toNat =
      (result actual).lastEdit := by
  rw [BitVec.toNat_ofNat]
  exact Nat.mod_eq_of_lt (result_exact_and_bounded actual).2.2.2.2.1

theorem python_final_edit_accepted (actual : GF128Bit.Word)
    (history : HostHistory) :
    observed (pythonFresh actual) history
      (BitVec.ofNat 2176 (result actual).lastEdit) = true := by
  rw [python_observed_eq_packed, final_edit_word]
  exact (result_exact_and_bounded actual).2.2.2.2.2.1

theorem csharp_final_edit_accepted (actual : GF128Bit.Word)
    (history : HostHistory) :
    observed (csharpFresh actual) history
      (BitVec.ofNat 2176 (result actual).lastEdit) = true := by
  rw [csharp_observed_eq_packed, final_edit_word]
  exact (result_exact_and_bounded actual).2.2.2.2.2.1

theorem both_host_bad_events_empty
    (pythonHistory csharpHistory : GF128Bit.Word → HostHistory) :
    {actual : GF128Bit.Word |
      (result actual).report.answer ≠ some actual ∨
      observed (pythonFresh actual) (pythonHistory actual)
        (BitVec.ofNat 2176 (result actual).lastEdit) ≠ true ∨
      observed (csharpFresh actual) (csharpHistory actual)
        (BitVec.ofNat 2176 (result actual).lastEdit) ≠ true} = ∅ := by
  ext actual
  simp only [Set.mem_ofPred_eq, Set.mem_empty_iff_false, iff_false, not_or, not_not]
  exact ⟨(result_exact_and_bounded actual).1,
    python_final_edit_accepted actual (pythonHistory actual),
    csharp_final_edit_accepted actual (csharpHistory actual)⟩

end Cryptopals.GCM64MemoizedRecovery64
