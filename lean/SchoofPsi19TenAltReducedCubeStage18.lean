import SchoofPsi19TenAltReducedData

namespace Cryptopals.SchoofPsi19TenAltReducedCubeStage18
open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_54 : (denote eCube).coeff 54 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 54 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_55 : (denote eCube).coeff 55 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 55 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_56 : (denote eCube).coeff 56 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 56 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltReducedCubeStage18
