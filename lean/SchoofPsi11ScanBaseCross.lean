import SchoofPsi11ScanData
import SchoofPsi11XStage177
import SchoofPsi11YRatioStage175
import SchoofPsi11XSquareStage177
import SchoofPsi11YConjugateStage177

/-! The projective scan's first Frobenius coordinates are the outputs of
    the separately kernel-checked binary-power ladders. -/
namespace Cryptopals.SchoofPsi11ScanBaseCross

theorem first_x_matches_checked_ladder :
    Cryptopals.SchoofPsi11ScanData.firstXPower =
      Cryptopals.SchoofPsi11XStage177.value1 := by
  decide

theorem first_y_matches_checked_ladder :
    Cryptopals.SchoofPsi11ScanData.firstYMultiplier =
      Cryptopals.SchoofPsi11YRatioStage175.value1 := by
  decide

theorem second_x_matches_checked_ladder :
    Cryptopals.SchoofPsi11ScanData.secondXPower =
      Cryptopals.SchoofPsi11XSquareStage177.value1 := by
  decide

theorem second_y_matches_checked_ladders :
    Cryptopals.SchoofPsi11ScanData.secondYMultiplier =
      Cryptopals.SchoofPsi11FastProof.mulMod
        Cryptopals.SchoofPsi11YRatioStage175.value1
        Cryptopals.SchoofPsi11YConjugateStage177.value1 := by
  decide +kernel

end Cryptopals.SchoofPsi11ScanBaseCross
