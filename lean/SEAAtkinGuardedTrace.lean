import SEAAtkinFiberInput
import SEAAtkinSourceGcdTrace

set_option autoImplicit false

/-! The accepted Python/C# Atkin input shape, source cache and source gcd
guards together imply retention of the true trace, conditional only on the
finite-field eta factorization and Frobenius action. -/
namespace Cryptopals.SEAAtkinGuardedTrace

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAAtkinFiberInput SEAAtkinSourceGcdTrace
open SEAAtkinGcdCheck SEAAtkinCachedOrbit SEAAtkinCandidateScan

theorem accepted_host_checks_retain_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (cells : List Int)
    (length : cells.length = ell + 2)
    (last : cells.getLast? = some 1)
    (order : Nat) (orderGreaterOne : 1 < order)
    (observedLiteral :
      SEAAtkinSourceCache.sourcePower p cells.dropLast order = [0, 1])
    (squarefreeCheck :
      (sourceMonicGcd p cells
        (SchoofIntegerCertificate.integerDerivative p cells)).length = 1)
    (properChecks : ∀ q : Nat, Nat.Prime q → q ∣ order →
      (sourceMonicGcd p cells
        (sourceIntegerAdd p
          (SEAAtkinSourceCache.sourcePower p cells.dropLast (order / q))
          (sourceIntegerNeg p [0, 1]))).length = 1)
    (a b c d : ZMod ell) (direction : Option (ZMod ell))
    (determinantNonzero : a * d - b * c ≠ 0)
    (ellGreaterTwo : 2 < ell)
    (etaValue : Option (ZMod ell) → K)
    (norm :
      (fromCoefficients (castCoefficients p cells)).map
        (algebraMap (ZMod p) K) =
          ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    a + d ∈ candidates ell (a * d - b * c) order := by
  let low := cells.dropLast
  let fiber := fromCoefficients (castCoefficients p cells)
  obtain ⟨split, monic, _, lowLength, lowDenotation⟩ :=
    accepted_fiber_cells p ell cells length last
  have fiberDenotation :
      fromCoefficients (castCoefficients p (low ++ [1])) = fiber := by
    rw [← split]
  have squarefreeLow :
      (sourceMonicGcd p (low ++ [1])
        (SchoofIntegerCertificate.integerDerivative p
          (low ++ [1]))).length = 1 := by
    dsimp only [low]
    rw [← split]
    exact squarefreeCheck
  have properLow : ∀ q : Nat, Nat.Prime q → q ∣ order →
      (sourceMonicGcd p (low ++ [1])
        (sourceIntegerAdd p
          (SEAAtkinSourceCache.sourcePower p low (order / q))
          (sourceIntegerNeg p [0, 1]))).length = 1 := by
    intro q prime divides
    dsimp only [low]
    rw [← split]
    exact properChecks q prime divides
  exact checked_source_cache_gcd_eta_retains_actual_trace
    p ell K fiber low monic lowLength lowDenotation fiberDenotation
    order orderGreaterOne observedLiteral squarefreeLow properLow
    a b c d direction determinantNonzero ellGreaterTwo etaValue
    norm frobeniusStep

end Cryptopals.SEAAtkinGuardedTrace
