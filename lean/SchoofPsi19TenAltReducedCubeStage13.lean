import SchoofPsi19TenAltReducedData

namespace Cryptopals.SchoofPsi19TenAltReducedCubeStage13
open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_39 : (denote eCube).coeff 39 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 39 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_40 : (denote eCube).coeff 40 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 40 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_41 : (denote eCube).coeff 41 =
    (denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 41 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi17EightXData.psi8Sq,
    Cryptopals.SchoofPsi13ClassicalData.psi8,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltReducedCubeStage13
