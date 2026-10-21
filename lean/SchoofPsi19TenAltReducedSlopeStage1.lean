import SchoofPsi19TenAltReducedData

namespace Cryptopals.SchoofPsi19TenAltReducedSlopeStage1
open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_3 : (denote Cryptopals.SchoofPsi17EightYData.sourceY8 - denote Cryptopals.SchoofPsi13ScalarData.two.y.constant * denote eCube).coeff 3 =
    (denote Cryptopals.SchoofPsi11SixData.coefficients * denote slopeFactor).coeff 3 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi17EightYData.sourceY8,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi11SixData.coefficients,
    Cryptopals.SchoofPsi19TenAltReducedData.slopeFactor,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_4 : (denote Cryptopals.SchoofPsi17EightYData.sourceY8 - denote Cryptopals.SchoofPsi13ScalarData.two.y.constant * denote eCube).coeff 4 =
    (denote Cryptopals.SchoofPsi11SixData.coefficients * denote slopeFactor).coeff 4 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi17EightYData.sourceY8,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi11SixData.coefficients,
    Cryptopals.SchoofPsi19TenAltReducedData.slopeFactor,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_5 : (denote Cryptopals.SchoofPsi17EightYData.sourceY8 - denote Cryptopals.SchoofPsi13ScalarData.two.y.constant * denote eCube).coeff 5 =
    (denote Cryptopals.SchoofPsi11SixData.coefficients * denote slopeFactor).coeff 5 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi17EightYData.sourceY8,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi11SixData.coefficients,
    Cryptopals.SchoofPsi19TenAltReducedData.slopeFactor,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltReducedSlopeStage1
