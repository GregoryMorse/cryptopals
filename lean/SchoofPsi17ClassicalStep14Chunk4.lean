import SchoofPsi17ClassicalStep14Chunk3

namespace Cryptopals.SchoofPsi17ClassicalStep14Chunk4

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_96 : (denote nineCube).coeff 96 =
    (denote nineSquare * denote psi9).coeff 96 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_97 : (denote nineCube).coeff 97 =
    (denote nineSquare * denote psi9).coeff 97 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_98 : (denote nineCube).coeff 98 =
    (denote nineSquare * denote psi9).coeff 98 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_99 : (denote nineCube).coeff 99 =
    (denote nineSquare * denote psi9).coeff 99 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_100 : (denote nineCube).coeff 100 =
    (denote nineSquare * denote psi9).coeff 100 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_101 : (denote nineCube).coeff 101 =
    (denote nineSquare * denote psi9).coeff 101 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_102 : (denote nineCube).coeff 102 =
    (denote nineSquare * denote psi9).coeff 102 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_103 : (denote nineCube).coeff 103 =
    (denote nineSquare * denote psi9).coeff 103 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

end Cryptopals.SchoofPsi17ClassicalStep14Chunk4
