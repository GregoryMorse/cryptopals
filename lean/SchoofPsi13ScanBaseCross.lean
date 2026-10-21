import SchoofPsi13ScanData
import SchoofPsi13XStage177
import SchoofPsi13YRatioStage175
import SchoofPsi13XSquareStage177
import SchoofPsi13YConjugateStage177

/-! The projective scan's first Frobenius coordinates are the outputs of
    the separately kernel-checked binary-power ladders. -/
namespace Cryptopals.SchoofPsi13ScanBaseCross

theorem first_x_matches_checked_ladder :
    Cryptopals.SchoofPsi13ScanData.firstXPower =
      Cryptopals.SchoofPsi13XStage177.value1 := by
  decide

theorem first_y_matches_checked_ladder :
    Cryptopals.SchoofPsi13ScanData.firstYMultiplier =
      Cryptopals.SchoofPsi13YRatioStage175.value1 := by
  decide

theorem second_x_matches_checked_ladder :
    Cryptopals.SchoofPsi13ScanData.secondXPower =
      Cryptopals.SchoofPsi13XSquareStage177.value1 := by
  decide

theorem second_y_matches_checked_ladders :
    Cryptopals.SchoofPsi13ScanData.secondYMultiplier =
      Cryptopals.SchoofPsi13FastProof.mulMod
        Cryptopals.SchoofPsi13YRatioStage175.value1
        Cryptopals.SchoofPsi13YConjugateStage177.value1 := by
  decide +kernel

end Cryptopals.SchoofPsi13ScanBaseCross
