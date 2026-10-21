import SchoofPsi19ClassicalStep0Chunk11

/-! Kernel-checked Ψ19 coefficient cells 96–96. -/
namespace Cryptopals.SchoofPsi19ClassicalStep0Chunk12

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_96 : (denote tenSquare).coeff 96 =
    (denote psi10 * denote psi10).coeff 96 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep0Chunk12
