import SchoofPsi19TenAltData
import SchoofPsi19ClassicalFinal

namespace Cryptopals.SchoofPsi19TenAltPhiCoeffStage21

open Cryptopals.SchoofPsi19TenAltData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

private theorem coeff_X_times (p : Polynomial (ZMod 233970423115425145524320034830162017933))
    (n : ℕ) : (X * p).coeff n =
      if 1 ≤ n then p.coeff (n - 1) else 0 := by
  simpa only [pow_one] using Polynomial.coeff_X_pow_mul' p 1 n

theorem coeff_63 : (denote phi10).coeff 63 =
    (X * (denote Cryptopals.SchoofPsi19ClassicalData.tenSquare *
      denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2) -
      denote Cryptopals.SchoofPsi17ClassicalData.psi9 *
        denote Cryptopals.SchoofPsi11PublishedData.coefficients).coeff 63 := by
  simp only [Polynomial.coeff_sub, coeff_X_times]
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19ClassicalData.tenSquare,
    Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2,
    Cryptopals.SchoofPsi17ClassicalData.psi9,
    Cryptopals.SchoofPsi11PublishedData.coefficients,
    denote, castCoefficients]
  decide

theorem coeff_64 : (denote phi10).coeff 64 =
    (X * (denote Cryptopals.SchoofPsi19ClassicalData.tenSquare *
      denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2) -
      denote Cryptopals.SchoofPsi17ClassicalData.psi9 *
        denote Cryptopals.SchoofPsi11PublishedData.coefficients).coeff 64 := by
  simp only [Polynomial.coeff_sub, coeff_X_times]
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19ClassicalData.tenSquare,
    Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2,
    Cryptopals.SchoofPsi17ClassicalData.psi9,
    Cryptopals.SchoofPsi11PublishedData.coefficients,
    denote, castCoefficients]
  decide

theorem coeff_65 : (denote phi10).coeff 65 =
    (X * (denote Cryptopals.SchoofPsi19ClassicalData.tenSquare *
      denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2) -
      denote Cryptopals.SchoofPsi17ClassicalData.psi9 *
        denote Cryptopals.SchoofPsi11PublishedData.coefficients).coeff 65 := by
  simp only [Polynomial.coeff_sub, coeff_X_times]
  simp [Polynomial.coeff_mul, phi10,
    Cryptopals.SchoofPsi19ClassicalData.tenSquare,
    Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2,
    Cryptopals.SchoofPsi17ClassicalData.psi9,
    Cryptopals.SchoofPsi11PublishedData.coefficients,
    denote, castCoefficients]
  decide

end Cryptopals.SchoofPsi19TenAltPhiCoeffStage21
