import SchoofPsi19TenAltReducedData

namespace Cryptopals.SchoofPsi19TenAltReducedSlopeStage19
open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_57 : (denote Cryptopals.SchoofPsi17EightYData.sourceY8 - denote Cryptopals.SchoofPsi13ScalarData.two.y.constant * denote eCube).coeff 57 =
    (denote Cryptopals.SchoofPsi11SixData.coefficients * denote slopeFactor).coeff 57 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi17EightYData.sourceY8,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi11SixData.coefficients,
    Cryptopals.SchoofPsi19TenAltReducedData.slopeFactor,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_58 : (denote Cryptopals.SchoofPsi17EightYData.sourceY8 - denote Cryptopals.SchoofPsi13ScalarData.two.y.constant * denote eCube).coeff 58 =
    (denote Cryptopals.SchoofPsi11SixData.coefficients * denote slopeFactor).coeff 58 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi17EightYData.sourceY8,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi11SixData.coefficients,
    Cryptopals.SchoofPsi19TenAltReducedData.slopeFactor,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_59 : (denote Cryptopals.SchoofPsi17EightYData.sourceY8 - denote Cryptopals.SchoofPsi13ScalarData.two.y.constant * denote eCube).coeff 59 =
    (denote Cryptopals.SchoofPsi11SixData.coefficients * denote slopeFactor).coeff 59 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi17EightYData.sourceY8,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi11SixData.coefficients,
    Cryptopals.SchoofPsi19TenAltReducedData.slopeFactor,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltReducedSlopeStage19
