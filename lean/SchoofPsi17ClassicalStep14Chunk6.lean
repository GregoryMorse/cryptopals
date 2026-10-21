import SchoofPsi17ClassicalStep14Chunk5

namespace Cryptopals.SchoofPsi17ClassicalStep14Chunk6

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_112 : (denote nineCube).coeff 112 =
    (denote nineSquare * denote psi9).coeff 112 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_113 : (denote nineCube).coeff 113 =
    (denote nineSquare * denote psi9).coeff 113 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_114 : (denote nineCube).coeff 114 =
    (denote nineSquare * denote psi9).coeff 114 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_115 : (denote nineCube).coeff 115 =
    (denote nineSquare * denote psi9).coeff 115 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_116 : (denote nineCube).coeff 116 =
    (denote nineSquare * denote psi9).coeff 116 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_117 : (denote nineCube).coeff 117 =
    (denote nineSquare * denote psi9).coeff 117 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_118 : (denote nineCube).coeff 118 =
    (denote nineSquare * denote psi9).coeff 118 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_119 : (denote nineCube).coeff 119 =
    (denote nineSquare * denote psi9).coeff 119 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

end Cryptopals.SchoofPsi17ClassicalStep14Chunk6
