import SEAAtkinCachedTrace
import SEAAtkinGcdCheck
import SEAAtkinSourceCache
import SchoofIntegerCertificate

set_option autoImplicit false

/-! Source-facing Atkin check: the hosts compare a low-first cached
Frobenius array with `[0,1]` and accept each manual gcd when its normalized
array has length one. The coefficient-array denotations and eta geometry
remain explicit premises. -/
namespace Cryptopals.SEAAtkinSourceGcdTrace

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAAtkinGcdCheck SEAAtkinCachedOrbit SEAAtkinCandidateScan

theorem checked_source_gcd_eta_retains_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (order : Nat) (orderGreaterOne : 1 < order)
    (fiber : (ZMod p)[X]) (fiberCells observedCells : List Int)
    (fiberDenotation :
      fromCoefficients (castCoefficients p fiberCells) = fiber)
    (observedDenotation :
      fromCoefficients (castCoefficients p observedCells) =
        cachedPower fiber order)
    (observedLiteral : observedCells = [0, 1])
    (squarefreeCheck :
      (sourceMonicGcd p fiberCells
        (SchoofIntegerCertificate.integerDerivative p fiberCells)).length = 1)
    (properChecks : ∀ q : Nat, Nat.Prime q → q ∣ order →
      ∃ frobeniusCells : List Int,
        fromCoefficients (castCoefficients p frobeniusCells) =
          cachedPower fiber (order / q) ∧
        (sourceMonicGcd p fiberCells
          (sourceIntegerAdd p frobeniusCells
            (sourceIntegerNeg p [0, 1]))).length = 1)
    (a b c d : ZMod ell) (direction : Option (ZMod ell))
    (determinantNonzero : a * d - b * c ≠ 0)
    (ellGreaterTwo : 2 < ell)
    (etaValue : Option (ZMod ell) → K)
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    a + d ∈ candidates ell (a * d - b * c) order := by
  have observedPolynomial : cachedPower fiber order = X := by
    rw [← observedDenotation, observedLiteral]
    simp [castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty]
  have observed : (cachedPower fiber order) %ₘ fiber = X %ₘ fiber := by
    rw [observedPolynomial]
  have squarefreeUnit :
      IsUnit (EuclideanDomain.gcd fiber (derivative fiber)) := by
    have derivativeDenotation :
        fromCoefficients (castCoefficients p
          (SchoofIntegerCertificate.integerDerivative p fiberCells)) =
            derivative fiber := by
      rw [SchoofIntegerCertificate.integerDerivative_correct,
        fiberDenotation]
    have checked :=
      (source_gcd_length_one_iff_coprime p fiberCells
        (SchoofIntegerCertificate.integerDerivative p fiberCells)).mp
          squarefreeCheck
    rwa [fiberDenotation, derivativeDenotation] at checked
  have proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (cachedPower fiber (order / q) - X)) := by
    intro q prime divides
    obtain ⟨frobeniusCells, frobeniusDenotation, checked⟩ :=
      properChecks q prime divides
    let cells := sourceIntegerAdd p frobeniusCells
      (sourceIntegerNeg p [0, 1])
    have denotation :
        fromCoefficients (castCoefficients p cells) =
          cachedPower fiber (order / q) - X := by
      dsimp [cells]
      rw [sourceIntegerAdd_correct, sourceIntegerNeg_correct,
        frobeniusDenotation]
      simp [castCoefficients, fromCoefficients_cons,
        fromCoefficients_empty]
      ring
    have unit := (source_gcd_length_one_iff_coprime p fiberCells cells).mp
      checked
    rwa [fiberDenotation, denotation] at unit
  exact SEAAtkinCachedTrace.checked_cached_eta_retains_actual_trace
    p ell K fiber a b c d direction order orderGreaterOne
    observed proper determinantNonzero ellGreaterTwo etaValue
    squarefreeUnit norm frobeniusStep

/-- A source-array gate with no abstract cached-power denotations: the
initial binary power, repeated squarings and selected compositions are the
manual integer operations. The input fiber's monicity and array denotations,
and the finite-field eta norm/Frobenius law, remain explicit premises. -/
theorem checked_source_cache_gcd_eta_retains_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (modulusLow : List Int)
    (monic : fiber.Monic)
    (lowLength : modulusLow.length = fiber.natDegree)
    (lowDenotation :
      fromCoefficients (castCoefficients p modulusLow) = fiber.eraseLead)
    (fiberDenotation :
      fromCoefficients (castCoefficients p (modulusLow ++ [1])) = fiber)
    (order : Nat) (orderGreaterOne : 1 < order)
    (observedLiteral :
      SEAAtkinSourceCache.sourcePower p modulusLow order = [0, 1])
    (squarefreeCheck :
      (sourceMonicGcd p (modulusLow ++ [1])
        (SchoofIntegerCertificate.integerDerivative p
          (modulusLow ++ [1]))).length = 1)
    (properChecks : ∀ q : Nat, Nat.Prime q → q ∣ order →
      (sourceMonicGcd p (modulusLow ++ [1])
        (sourceIntegerAdd p
          (SEAAtkinSourceCache.sourcePower p modulusLow (order / q))
          (sourceIntegerNeg p [0, 1]))).length = 1)
    (a b c d : ZMod ell) (direction : Option (ZMod ell))
    (determinantNonzero : a * d - b * c ≠ 0)
    (ellGreaterTwo : 2 < ell)
    (etaValue : Option (ZMod ell) → K)
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    a + d ∈ candidates ell (a * d - b * c) order := by
  have squarefreeUnit :
      IsUnit (EuclideanDomain.gcd fiber (derivative fiber)) := by
    have derivativeDenotation :
        fromCoefficients (castCoefficients p
          (SchoofIntegerCertificate.integerDerivative p
            (modulusLow ++ [1]))) = derivative fiber := by
      rw [SchoofIntegerCertificate.integerDerivative_correct,
        fiberDenotation]
    have checked :=
      (source_gcd_length_one_iff_coprime p (modulusLow ++ [1])
        (SchoofIntegerCertificate.integerDerivative p
          (modulusLow ++ [1]))).mp squarefreeCheck
    rwa [fiberDenotation, derivativeDenotation] at checked
  have proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (fromCoefficients (castCoefficients p
          (SEAAtkinSourceCache.sourcePower p modulusLow (order / q))) - X)) := by
    intro q prime divides
    let powerCells := SEAAtkinSourceCache.sourcePower p modulusLow (order / q)
    let testCells := sourceIntegerAdd p powerCells (sourceIntegerNeg p [0, 1])
    have testDenotation :
        fromCoefficients (castCoefficients p testCells) =
          fromCoefficients (castCoefficients p powerCells) - X := by
      dsimp [testCells]
      rw [sourceIntegerAdd_correct, sourceIntegerNeg_correct]
      simp [castCoefficients, fromCoefficients_cons,
        fromCoefficients_empty]
      ring
    have checked :=
      (source_gcd_length_one_iff_coprime p (modulusLow ++ [1])
        testCells).mp (properChecks q prime divides)
    rwa [fiberDenotation, testDenotation] at checked
  have exactOrbitAll (s : Option (ZMod ell)) :
      Function.minimalPeriod (fun x : K => x ^ Nat.card (ZMod p))
        (etaValue s) = order := by
    have root := SEAAtkinFiberToTrace.norm_value_is_root
      p ell K fiber etaValue norm s
    exact SEAAtkinSourceCache.checked_source_root_has_exact_frobenius_orbit
      p K fiber modulusLow monic lowLength lowDenotation
      fiberDenotation (etaValue s) root order observedLiteral proper
  exact SEAAtkinCachedTrace.eta_retains_from_exact_orbits
    p ell K fiber a b c d direction order orderGreaterOne
    determinantNonzero ellGreaterTwo etaValue exactOrbitAll
    squarefreeUnit norm frobeniusStep

end Cryptopals.SEAAtkinSourceGcdTrace
