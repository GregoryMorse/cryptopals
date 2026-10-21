import SchoofPsi19TenAltReducedData

namespace Cryptopals.SchoofPsi19TenAltReducedSlopeStage14
open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_42 : (denote Cryptopals.SchoofPsi17EightYData.sourceY8 - denote Cryptopals.SchoofPsi13ScalarData.two.y.constant * denote eCube).coeff 42 =
    (denote Cryptopals.SchoofPsi11SixData.coefficients * denote slopeFactor).coeff 42 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi17EightYData.sourceY8,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi11SixData.coefficients,
    Cryptopals.SchoofPsi19TenAltReducedData.slopeFactor,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_43 : (denote Cryptopals.SchoofPsi17EightYData.sourceY8 - denote Cryptopals.SchoofPsi13ScalarData.two.y.constant * denote eCube).coeff 43 =
    (denote Cryptopals.SchoofPsi11SixData.coefficients * denote slopeFactor).coeff 43 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi17EightYData.sourceY8,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi11SixData.coefficients,
    Cryptopals.SchoofPsi19TenAltReducedData.slopeFactor,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_44 : (denote Cryptopals.SchoofPsi17EightYData.sourceY8 - denote Cryptopals.SchoofPsi13ScalarData.two.y.constant * denote eCube).coeff 44 =
    (denote Cryptopals.SchoofPsi11SixData.coefficients * denote slopeFactor).coeff 44 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi17EightYData.sourceY8,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofPsi19TenAltReducedData.eCube,
    Cryptopals.SchoofPsi11SixData.coefficients,
    Cryptopals.SchoofPsi19TenAltReducedData.slopeFactor,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltReducedSlopeStage14
