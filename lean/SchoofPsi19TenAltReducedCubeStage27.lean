import SchoofPsi19TenAltReducedData

namespace Cryptopals.SchoofPsi19TenAltReducedCubeStage27
open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_81 : (denote eCube).coeff 81 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 81 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_82 : (denote eCube).coeff 82 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 82 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_83 : (denote eCube).coeff 83 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 83 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltReducedCubeStage27
