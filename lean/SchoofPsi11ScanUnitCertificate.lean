import SchoofPsi11ScanTargetUnitData
import SchoofPsi11ScanCandidateUnitData
import SchoofPsi11ScanCubicUnitData
import SchoofPsi11ScanCandidateHUnitData
import SchoofPsi11ScanFirstDoubleZUnitData
import SchoofPsi11ScanThreeZUnitData
import SchoofPsi11ScanFourZUnitData
import SchoofPsi11ScanSevenZUnitData

/-! Proposed quotient inverses are checked by the kernel against the
    fast reducer, whose equality with polynomial remainders is proved. -/
namespace Cryptopals.SchoofPsi11ScanUnitCertificate
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem target_checked :
    Cryptopals.SchoofPsi11FastProof.mulMod
      Cryptopals.SchoofPsi11ScanTargetUnitData.value
      Cryptopals.SchoofPsi11ScanTargetUnitData.inverse = [1] := by
  decide +kernel

theorem candidate_checked :
    Cryptopals.SchoofPsi11FastProof.mulMod
      Cryptopals.SchoofPsi11ScanCandidateUnitData.value
      Cryptopals.SchoofPsi11ScanCandidateUnitData.inverse = [1] := by
  decide +kernel

theorem cubic_checked :
    Cryptopals.SchoofPsi11FastProof.mulMod
      Cryptopals.SchoofPsi11ScanCubicUnitData.value
      Cryptopals.SchoofPsi11ScanCubicUnitData.inverse = [1] := by
  decide +kernel

theorem candidate_h_checked :
    Cryptopals.SchoofPsi11FastProof.mulMod
      Cryptopals.SchoofPsi11ScanCandidateHUnitData.value
      Cryptopals.SchoofPsi11ScanCandidateHUnitData.inverse = [1] := by
  decide +kernel

theorem first_double_z_checked :
    Cryptopals.SchoofPsi11FastProof.mulMod
      Cryptopals.SchoofPsi11ScanFirstDoubleZUnitData.value
      Cryptopals.SchoofPsi11ScanFirstDoubleZUnitData.inverse = [1] := by
  decide +kernel

theorem three_z_checked :
    Cryptopals.SchoofPsi11FastProof.mulMod
      Cryptopals.SchoofPsi11ScanThreeZUnitData.value
      Cryptopals.SchoofPsi11ScanThreeZUnitData.inverse = [1] := by
  decide +kernel

theorem four_z_checked :
    Cryptopals.SchoofPsi11FastProof.mulMod
      Cryptopals.SchoofPsi11ScanFourZUnitData.value
      Cryptopals.SchoofPsi11ScanFourZUnitData.inverse = [1] := by
  decide +kernel

theorem seven_z_checked :
    Cryptopals.SchoofPsi11FastProof.mulMod
      Cryptopals.SchoofPsi11ScanSevenZUnitData.value
      Cryptopals.SchoofPsi11ScanSevenZUnitData.inverse = [1] := by
  decide +kernel

end Cryptopals.SchoofPsi11ScanUnitCertificate
