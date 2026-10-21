import SchoofPsi19ClassicalStep1Chunk17

/-! Kernel-checked Ψ19 coefficient cells 144–144. -/
namespace Cryptopals.SchoofPsi19ClassicalStep1Chunk18

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_144 : (denote tenCube).coeff 144 =
    (denote tenSquare * denote psi10).coeff 144 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep1Chunk18
