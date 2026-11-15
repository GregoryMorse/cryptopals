import MD4WangFirstDifference55
import MD4Paper124Path55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096

/-! Weaker corrected-paper path. Public word algebra is reused from
MD4WangFirstDifference55; only path-dependent results and private support are rechecked.
Generated candidates require source/name acceptance. -/
namespace Cryptopals.MD4Paper124FirstDifference55


open Cryptopals.MD4WangFirstDifference55

abbrev WordBlock := @Cryptopals.MD4WangFirstDifference55.WordBlock

theorem full_path_sets_d1_bit_six_zero (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.stepWord block 1).getLsbD 6 = false := by
  have selected := (List.all_eq_true.mp path)
    (⟨1, 6, true, 49, 0⟩ : Cryptopals.MD4Path55.BitCondition)
    (by decide)
  simpa [Cryptopals.MD4Path55.holds] using selected

theorem full_path_first_positive_difference (block : WordBlock)
    (path : Cryptopals.MD4Paper124Path55.conditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4WordEncoding55.differentialBlock block) 1 =
      Cryptopals.MD4Path55.stepWord block 1 + 0x00000040 := by
  exact Cryptopals.MD4WangFirstDifference55.second_step_positive_difference block
    (Cryptopals.MD4Paper124FirstDifference55.full_path_sets_d1_bit_six_zero block path)


end Cryptopals.MD4Paper124FirstDifference55
