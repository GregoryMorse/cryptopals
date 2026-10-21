import SchoofPsi19TenAltReducedData

namespace Cryptopals.SchoofPsi19TenAltReducedCubeStage2
open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_6 : (denote eCube).coeff 6 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 6 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_7 : (denote eCube).coeff 7 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 7 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_8 : (denote eCube).coeff 8 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 8 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltReducedCubeStage2
