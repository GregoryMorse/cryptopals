import GCM64OptimizedController
import GCM64PackedBoolean64

set_option autoImplicit false

/-! The variable-window controller uses the same fully computable packed
observation as the fixed-window controller. This joins the controller's
adaptive row selection to the proved observation law on every 128-bit word. -/
namespace Cryptopals.GCM64OptimizedPacked64

open GCM64PackedBoolean64

/-- The word-effect route uses the same selected edit bits and output-bit
    tests as the host's cached column-effect observation. -/
noncomputable def sourceWordObservation (actual : GF128Bit.Word) (tweak : Nat) : Bool :=
  (List.finRange 32).all (fun output =>
    decide (GCM64UniversalWordWindow.wordEffect
      (GCM64CandidateEffect.editsOfList
        (GCM64CandidateEffect.selectedBitsFromTweak tweak)) actual output = 0))

theorem source_word_observation_iff (actual : GF128Bit.Word) (tweak : Nat) :
    sourceWordObservation actual tweak = true ↔
      GCM64RankRefinement.keyEffect tweak (GF128Rabin.wordToField actual) = 0 := by
  unfold sourceWordObservation
  rw [List.all_eq_true]
  constructor
  · intro cells
    funext output
    have cell := cells output (List.mem_finRange output)
    have sourceCell :
        GCM64UniversalWordWindow.wordEffect
          (GCM64CandidateEffect.editsOfList
            (GCM64CandidateEffect.selectedBitsFromTweak tweak)) actual output = 0 := by
      simpa only [decide_eq_true_eq] using cell
    simpa only [Pi.zero_apply] using
      (GCM64RankRefinement.key_effect_word tweak actual output).trans sourceCell
  · intro zero output _
    have cell := congrFun zero output
    have sourceCell :
        GCM64UniversalWordWindow.wordEffect
          (GCM64CandidateEffect.editsOfList
            (GCM64CandidateEffect.selectedBitsFromTweak tweak)) actual output = 0 := by
      simpa only [Pi.zero_apply] using
        (GCM64RankRefinement.key_effect_word tweak actual output).symm.trans cell
    exact decide_eq_true sourceCell

theorem source_word_observation_eq_packed (actual : GF128Bit.Word) (tweak : Nat) :
    sourceWordObservation actual tweak = packedObservation actual tweak := by
  apply Bool.eq_iff_iff.mpr
  exact (source_word_observation_iff actual tweak).trans
    ((packed_observation_iff actual tweak).trans
      (GCM64PackedObservation64.packed_effect_iff actual tweak)).symm

theorem optimized_packed_recover_exact (actual : GF128Bit.Word) :
    (GCM64OptimizedController.recover (packedObservation actual)).answer = some actual :=
  GCM64OptimizedController.recover_correct actual (packedObservation actual)
    (packed_correct actual)

theorem optimized_packed_resources (actual : GF128Bit.Word) :
    (GCM64OptimizedController.recover (packedObservation actual)).queries ≤ 16646018 ∧
      (GCM64OptimizedController.recover (packedObservation actual)).rounds ≤ 127 :=
  ⟨GCM64OptimizedController.recover_query_cap (packedObservation actual),
    GCM64OptimizedController.recover_round_cap (packedObservation actual)⟩

theorem optimized_packed_bad_event_empty :
    {actual : GF128Bit.Word |
      (GCM64OptimizedController.recover (packedObservation actual)).answer ≠ some actual} = ∅ :=
  GCM64OptimizedController.whole_bad_event_empty packedObservation packed_correct

end Cryptopals.GCM64OptimizedPacked64
