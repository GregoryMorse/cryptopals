import SchoofPsi17ScanData
import SchoofPsi17XStage177
import SchoofPsi17YRatioStage175
import SchoofPsi17XSquareStage177
import SchoofPsi17YConjugateStage177
import SchoofPsi17FastProof

/-! Check that the proposed Frobenius point arrays agree with the
    independently checked binary-power ladder outputs. -/
namespace Cryptopals.SchoofPsi17ScanBaseCross

set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi17ScanData

theorem first_x_matches_checked_ladder :
    firstX.constant = Cryptopals.SchoofPsi17XStage177.value1 := by
  decide +kernel

theorem first_y_matches_checked_ladder :
    firstY.timesY = Cryptopals.SchoofPsi17YRatioStage175.value1 := by
  decide +kernel

theorem second_x_matches_checked_ladder :
    secondX.constant = Cryptopals.SchoofPsi17XSquareStage177.value1 := by
  decide +kernel

theorem second_y_matches_checked_ladders :
    secondY.timesY = Cryptopals.SchoofPsi17FastProof.mulMod
      Cryptopals.SchoofPsi17YRatioStage175.value1
      Cryptopals.SchoofPsi17YConjugateStage177.value1 := by
  decide +kernel

end Cryptopals.SchoofPsi17ScanBaseCross
