import SchoofPsi19TenAltReducedData

namespace Cryptopals.SchoofPsi19TenAltReducedCoreStage46
open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_138 : (denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * denote slopeFactor ^ 2 + denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * (denote Cryptopals.SchoofPsi19ClassicalData.tenCube * denote Cryptopals.SchoofPsi11SixData.coefficients) - 2 * (denote Cryptopals.SchoofPsi13ScalarData.two.x.constant * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2) * denote Cryptopals.SchoofPsi19ClassicalData.tenSquare).coeff 138 =
    (denote Cryptopals.SchoofPsi19TenAltData.phi10 * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 138 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2,
    Cryptopals.SchoofPsi19TenAltReducedData.slopeFactor,
    Cryptopals.SchoofPsi19ClassicalData.tenCube,
    Cryptopals.SchoofPsi11SixData.coefficients,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofPsi17EightXData.psi8SqPsi2,
    Cryptopals.SchoofPsi19ClassicalData.tenSquare,
    Cryptopals.SchoofPsi19TenAltData.phi10,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_139 : (denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * denote slopeFactor ^ 2 + denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * (denote Cryptopals.SchoofPsi19ClassicalData.tenCube * denote Cryptopals.SchoofPsi11SixData.coefficients) - 2 * (denote Cryptopals.SchoofPsi13ScalarData.two.x.constant * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2) * denote Cryptopals.SchoofPsi19ClassicalData.tenSquare).coeff 139 =
    (denote Cryptopals.SchoofPsi19TenAltData.phi10 * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 139 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2,
    Cryptopals.SchoofPsi19TenAltReducedData.slopeFactor,
    Cryptopals.SchoofPsi19ClassicalData.tenCube,
    Cryptopals.SchoofPsi11SixData.coefficients,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofPsi17EightXData.psi8SqPsi2,
    Cryptopals.SchoofPsi19ClassicalData.tenSquare,
    Cryptopals.SchoofPsi19TenAltData.phi10,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

theorem coeff_140 : (denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * denote slopeFactor ^ 2 + denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * (denote Cryptopals.SchoofPsi19ClassicalData.tenCube * denote Cryptopals.SchoofPsi11SixData.coefficients) - 2 * (denote Cryptopals.SchoofPsi13ScalarData.two.x.constant * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2) * denote Cryptopals.SchoofPsi19ClassicalData.tenSquare).coeff 140 =
    (denote Cryptopals.SchoofPsi19TenAltData.phi10 * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 140 := by
  simp [Polynomial.coeff_add, Polynomial.coeff_sub,
    Polynomial.coeff_mul, pow_two,
    Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2,
    Cryptopals.SchoofPsi19TenAltReducedData.slopeFactor,
    Cryptopals.SchoofPsi19ClassicalData.tenCube,
    Cryptopals.SchoofPsi11SixData.coefficients,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofPsi17EightXData.psi8SqPsi2,
    Cryptopals.SchoofPsi19ClassicalData.tenSquare,
    Cryptopals.SchoofPsi19TenAltData.phi10,
    denote, Cryptopals.SchoofIntBridge.castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltReducedCoreStage46
