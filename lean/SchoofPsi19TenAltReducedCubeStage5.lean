import SchoofPsi19TenAltReducedData

namespace Cryptopals.SchoofPsi19TenAltReducedCubeStage5
open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_15 : (denote eCube).coeff 15 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 15 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_16 : (denote eCube).coeff 16 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 16 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_17 : (denote eCube).coeff 17 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 17 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltReducedCubeStage5
