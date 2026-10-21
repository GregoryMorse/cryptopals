import SEAAtkinMutableCache
import SEAAtkinFastCacheAgreement
import SEAAtkinGuardedTrace

set_option autoImplicit false

/-! The host-shaped mutable Atkin cache can supply the literal Frobenius
checks consumed by the accepted trace theorem. This still models the
coefficient arithmetic and control flow rather than Python/C# runtime
semantics. -/
namespace Cryptopals.SEAAtkinHostTrace

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAAtkinGuardedTrace SEAAtkinSourceGcdTrace
open SEAAtkinGcdCheck SEAAtkinCachedOrbit SEAAtkinCandidateScan
open SEAAtkinMutableCache
open SEAAtkinFastCacheAgreement

theorem accepted_mutable_cache_checks_retain_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (cells : List Int)
    (length : cells.length = ell + 2)
    (last : cells.getLast? = some 1)
    (order : Nat) (orderGreaterOne : 1 < order)
    (observedHost : hostPower p cells.dropLast order = [0, 1])
    (squarefreeCheck :
      (sourceMonicGcd p cells
        (SchoofIntegerCertificate.integerDerivative p cells)).length = 1)
    (properHostChecks : ∀ q : Nat, Nat.Prime q → q ∣ order →
      (sourceMonicGcd p cells
        (sourceIntegerAdd p
          (hostPower p cells.dropLast (order / q))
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
  have observedLiteral :
      SEAAtkinSourceCache.sourcePower p cells.dropLast order = [0, 1] := by
    simpa only [host_power_eq_source_power] using observedHost
  have properChecks : ∀ q : Nat, Nat.Prime q → q ∣ order →
      (sourceMonicGcd p cells
        (sourceIntegerAdd p
          (SEAAtkinSourceCache.sourcePower p cells.dropLast (order / q))
          (sourceIntegerNeg p [0, 1]))).length = 1 := by
    intro q prime divides
    simpa only [host_power_eq_source_power] using
      properHostChecks q prime divides
  exact accepted_host_checks_retain_actual_trace
    p ell K cells length last order orderGreaterOne
    observedLiteral squarefreeCheck properChecks a b c d direction
    determinantNonzero ellGreaterTwo etaValue norm frobeniusStep

theorem accepted_fast_cache_checks_retain_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (cells reciprocal : List Int)
    (length : cells.length = ell + 2)
    (last : cells.getLast? = some 1)
    (cacheNonempty : 0 < reciprocal.length)
    (cacheCorrect :
      let fiber := fromCoefficients
        (castCoefficients p (cells.dropLast ++ [1]))
      X ^ reciprocal.length ∣
        1 - fiber.reflect fiber.natDegree *
          fromCoefficients (castCoefficients p reciprocal))
    (order : Nat) (orderGreaterOne : 1 < order)
    (observedFast :
      fastPower p cells.dropLast reciprocal order = [0, 1])
    (squarefreeCheck :
      (sourceMonicGcd p cells
        (SchoofIntegerCertificate.integerDerivative p cells)).length = 1)
    (properFastChecks : ∀ q : Nat, Nat.Prime q → q ∣ order →
      (sourceMonicGcd p cells
        (sourceIntegerAdd p
          (fastPower p cells.dropLast reciprocal (order / q))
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
  have observedHost :
      hostPower p cells.dropLast order = [0, 1] := by
    simpa only [fast_power_eq_source_power p cells.dropLast reciprocal
      order cacheNonempty cacheCorrect,
      host_power_eq_source_power] using observedFast
  have properHostChecks : ∀ q : Nat, Nat.Prime q → q ∣ order →
      (sourceMonicGcd p cells
        (sourceIntegerAdd p
          (hostPower p cells.dropLast (order / q))
          (sourceIntegerNeg p [0, 1]))).length = 1 := by
    intro q prime divides
    simpa only [fast_power_eq_source_power p cells.dropLast reciprocal
      (order / q) cacheNonempty cacheCorrect,
      host_power_eq_source_power] using
        properFastChecks q prime divides
  exact accepted_mutable_cache_checks_retain_actual_trace
    p ell K cells length last order orderGreaterOne
    observedHost squarefreeCheck properHostChecks a b c d direction
    determinantNonzero ellGreaterTwo etaValue norm frobeniusStep

theorem accepted_initialized_fast_checks_retain_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (cells : List Int)
    (length : cells.length = ell + 2)
    (last : cells.getLast? = some 1)
    (order : Nat) (orderGreaterOne : 1 < order)
    (observedFast :
      fastPower p cells.dropLast [1] order = [0, 1])
    (squarefreeCheck :
      (sourceMonicGcd p cells
        (SchoofIntegerCertificate.integerDerivative p cells)).length = 1)
    (properFastChecks : ∀ q : Nat, Nat.Prime q → q ∣ order →
      (sourceMonicGcd p cells
        (sourceIntegerAdd p
          (fastPower p cells.dropLast [1] (order / q))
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
  let fiber := fromCoefficients
    (castCoefficients p (cells.dropLast ++ [1]))
  have monic : fiber.Monic :=
    (SEAAtkinFiberInput.appended_unit_fiber p cells.dropLast).1
  exact accepted_fast_cache_checks_retain_actual_trace
    p ell K cells [1] length last (by decide)
    (SEAAtkinFastReduction.singleton_cache_correct p fiber monic)
    order orderGreaterOne observedFast squarefreeCheck properFastChecks
    a b c d direction determinantNonzero ellGreaterTwo etaValue
    norm frobeniusStep

end Cryptopals.SEAAtkinHostTrace
