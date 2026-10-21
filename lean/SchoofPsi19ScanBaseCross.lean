import SchoofPsi19ScanData
import SchoofPsi19XStage177
import SchoofPsi19YRatioStage175
import SchoofPsi19XSquareStage177
import SchoofPsi19YConjugateStage177
import SchoofPsi19FastProof

/-! Check that the proposed Frobenius point arrays agree with the
    independently checked binary-power ladder outputs. -/
namespace Cryptopals.SchoofPsi19ScanBaseCross

set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi19ScanData

theorem first_x_matches_checked_ladder :
    firstX.constant = Cryptopals.SchoofPsi19XStage177.value1 := by
  decide +kernel

theorem first_y_matches_checked_ladder :
    firstY.timesY = Cryptopals.SchoofPsi19YRatioStage175.value1 := by
  decide +kernel

theorem second_x_matches_checked_ladder :
    secondX.constant = Cryptopals.SchoofPsi19XSquareStage177.value1 := by
  decide +kernel

theorem second_y_matches_checked_ladders :
    secondY.timesY = Cryptopals.SchoofPsi19FastProof.mulMod
      Cryptopals.SchoofPsi19YRatioStage175.value1
      Cryptopals.SchoofPsi19YConjugateStage177.value1 := by
  decide +kernel

end Cryptopals.SchoofPsi19ScanBaseCross
