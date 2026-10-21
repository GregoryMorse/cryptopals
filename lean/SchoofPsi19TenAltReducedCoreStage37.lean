import SchoofPsi19TenAltReducedData

namespace Cryptopals.SchoofPsi19TenAltReducedCoreStage37
open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_111 : (denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * denote slopeFactor ^ 2 + denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * (denote Cryptopals.SchoofPsi19ClassicalData.tenCube * denote Cryptopals.SchoofPsi11SixData.coefficients) - 2 * (denote Cryptopals.SchoofPsi13ScalarData.two.x.constant * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2) * denote Cryptopals.SchoofPsi19ClassicalData.tenSquare).coeff 111 =
    (denote Cryptopals.SchoofPsi19TenAltData.phi10 * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 111 := by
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

theorem coeff_112 : (denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * denote slopeFactor ^ 2 + denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * (denote Cryptopals.SchoofPsi19ClassicalData.tenCube * denote Cryptopals.SchoofPsi11SixData.coefficients) - 2 * (denote Cryptopals.SchoofPsi13ScalarData.two.x.constant * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2) * denote Cryptopals.SchoofPsi19ClassicalData.tenSquare).coeff 112 =
    (denote Cryptopals.SchoofPsi19TenAltData.phi10 * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 112 := by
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

theorem coeff_113 : (denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * denote slopeFactor ^ 2 + denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * (denote Cryptopals.SchoofPsi19ClassicalData.tenCube * denote Cryptopals.SchoofPsi11SixData.coefficients) - 2 * (denote Cryptopals.SchoofPsi13ScalarData.two.x.constant * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2) * denote Cryptopals.SchoofPsi19ClassicalData.tenSquare).coeff 113 =
    (denote Cryptopals.SchoofPsi19TenAltData.phi10 * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2).coeff 113 := by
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

end Cryptopals.SchoofPsi19TenAltReducedCoreStage37
