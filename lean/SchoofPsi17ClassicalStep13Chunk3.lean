import SchoofPsi17ClassicalStep13Chunk2

namespace Cryptopals.SchoofPsi17ClassicalStep13Chunk3

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_72 : (denote nineSquare).coeff 72 =
    (denote psi9 * denote psi9).coeff 72 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineSquare, psi9, psi9]
  decide

theorem coeff_73 : (denote nineSquare).coeff 73 =
    (denote psi9 * denote psi9).coeff 73 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineSquare, psi9, psi9]
  decide

theorem coeff_74 : (denote nineSquare).coeff 74 =
    (denote psi9 * denote psi9).coeff 74 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineSquare, psi9, psi9]
  decide

theorem coeff_75 : (denote nineSquare).coeff 75 =
    (denote psi9 * denote psi9).coeff 75 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineSquare, psi9, psi9]
  decide

theorem coeff_76 : (denote nineSquare).coeff 76 =
    (denote psi9 * denote psi9).coeff 76 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineSquare, psi9, psi9]
  decide

theorem coeff_77 : (denote nineSquare).coeff 77 =
    (denote psi9 * denote psi9).coeff 77 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineSquare, psi9, psi9]
  decide

theorem coeff_78 : (denote nineSquare).coeff 78 =
    (denote psi9 * denote psi9).coeff 78 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineSquare, psi9, psi9]
  decide

theorem coeff_79 : (denote nineSquare).coeff 79 =
    (denote psi9 * denote psi9).coeff 79 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineSquare, psi9, psi9]
  decide

theorem coeff_80 : (denote nineSquare).coeff 80 =
    (denote psi9 * denote psi9).coeff 80 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineSquare, psi9, psi9]
  decide

end Cryptopals.SchoofPsi17ClassicalStep13Chunk3
