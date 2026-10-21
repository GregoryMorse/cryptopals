import SchoofPsi17ClassicalStep14Chunk4

namespace Cryptopals.SchoofPsi17ClassicalStep14Chunk5

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_104 : (denote nineCube).coeff 104 =
    (denote nineSquare * denote psi9).coeff 104 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_105 : (denote nineCube).coeff 105 =
    (denote nineSquare * denote psi9).coeff 105 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_106 : (denote nineCube).coeff 106 =
    (denote nineSquare * denote psi9).coeff 106 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_107 : (denote nineCube).coeff 107 =
    (denote nineSquare * denote psi9).coeff 107 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_108 : (denote nineCube).coeff 108 =
    (denote nineSquare * denote psi9).coeff 108 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_109 : (denote nineCube).coeff 109 =
    (denote nineSquare * denote psi9).coeff 109 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_110 : (denote nineCube).coeff 110 =
    (denote nineSquare * denote psi9).coeff 110 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

theorem coeff_111 : (denote nineCube).coeff 111 =
    (denote nineSquare * denote psi9).coeff 111 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

end Cryptopals.SchoofPsi17ClassicalStep14Chunk5
