import SchoofPsi19TenAltReducedData

namespace Cryptopals.SchoofPsi19TenAltReducedCoreStage0
open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_0 : (denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * denote slopeFactor ^ 2 + denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * (denote Cryptopals.SchoofPsi19ClassicalData.tenCube * denote Cryptopals.SchoofPsi11SixData.coefficients) - 2 * (denote Cryptopals.SchoofPsi13ScalarData.two.x.constant * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2) * denote Cryptopals.SchoofPsi19ClassicalData.tenSquare).coeff 0 =
    (denote Cryptopals.SchoofPsi19TenAltData.phi10 * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 0 := by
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

theorem coeff_1 : (denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * denote slopeFactor ^ 2 + denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * (denote Cryptopals.SchoofPsi19ClassicalData.tenCube * denote Cryptopals.SchoofPsi11SixData.coefficients) - 2 * (denote Cryptopals.SchoofPsi13ScalarData.two.x.constant * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2) * denote Cryptopals.SchoofPsi19ClassicalData.tenSquare).coeff 1 =
    (denote Cryptopals.SchoofPsi19TenAltData.phi10 * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 1 := by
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

theorem coeff_2 : (denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * denote slopeFactor ^ 2 + denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * (denote Cryptopals.SchoofPsi19ClassicalData.tenCube * denote Cryptopals.SchoofPsi11SixData.coefficients) - 2 * (denote Cryptopals.SchoofPsi13ScalarData.two.x.constant * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2) * denote Cryptopals.SchoofPsi19ClassicalData.tenSquare).coeff 2 =
    (denote Cryptopals.SchoofPsi19TenAltData.phi10 * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 2 := by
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

end Cryptopals.SchoofPsi19TenAltReducedCoreStage0
