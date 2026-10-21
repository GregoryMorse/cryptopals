import ConcreteChallenge60TwistProjection11
import ConcreteChallenge60TwistProjection107
import ConcreteChallenge60TwistProjection197
import ConcreteChallenge60TwistProjection1621
import ConcreteChallenge60TwistProjection105143
import ConcreteChallenge60TwistProjection405373
import ConcreteChallenge60TwistProjection2323367
import ConcreteChallenge60TwistProjectionCombined

/-! The seven concrete factor probes pass the host-shaped x-only ladder's
    exact-order acceptance tests within its 128-bit fixed loop. -/
namespace Cryptopals.ConcreteChallenge60TwistSearch

open Cryptopals.ConcreteCurve
open Cryptopals.MontgomeryLadder
open Cryptopals.QuadraticTwistCount
open Cryptopals.QuadraticTwistLadder
open Cryptopals.QuadraticTwistProjective
open Cryptopals.ConcreteChallenge60TwistScalar
open Cryptopals.ConcreteChallenge60TwistWitnesses

private abbrev Twist := shortCurve (shortA (178 : F) * 2 ^ 2)
  (shortB (178 : F) * 2 ^ 3)
private abbrev twistOrder : Nat := 233970423115425145549737651362517029924

def PrimeProbe (input projected : F) (order : Nat) : Prop :=
  (¬ ∃ y : F, y ^ 2 = rhs 534 input) ∧
  input ≠ 0 ∧
  projected ≠ 0 ∧
  hostLadderX (534 : F) input (twistOrder / order) 128 = projected ∧
  hostLadderX (534 : F) projected order 128 = 0 ∧
  hostLadderX (534 : F) projected 1 128 ≠ 0

theorem prime_probe_of_exact_projection (seed : Twist.Point)
    (input projected : F) (order : Nat)
    (seedCoordinate : groupU (178 : F) 2 seed = some input)
    (inputNonzero : input ≠ 0)
    (inputRejected : ¬ ∃ y : F, y ^ 2 = rhs 534 input)
    (projectedCoordinate : groupU (178 : F) 2
      ((twistOrder / order) • seed) = some projected)
    (projectedOrder : addOrderOf ((twistOrder / order) • seed) = order)
    (projectedNonzero : projected ≠ 0)
    (cofactorBound : twistOrder / order < 2 ^ 128)
    (orderBound : order < 2 ^ 128) :
    PrimeProbe input projected order := by
  refine ⟨inputRejected, inputNonzero, projectedNonzero, ?_, ?_, ?_⟩
  · have ladder := host_twist_ladder_all_bounded input seed seedCoordinate
      inputNonzero (twistOrder / order) 128 cofactorBound
    simpa only [projectedCoordinate, Option.getD_some] using ladder
  · have ladder := host_twist_ladder_all_bounded projected
      ((twistOrder / order) • seed) projectedCoordinate projectedNonzero
      order 128 orderBound
    have period : order • ((twistOrder / order) • seed) = 0 := by
      simpa only [projectedOrder] using
        (addOrderOf_nsmul_eq_zero ((twistOrder / order) • seed))
    rw [period] at ladder
    simpa [groupU, shortGroupX] using ladder
  · have ladder := host_twist_ladder_all_bounded projected
      ((twistOrder / order) • seed) projectedCoordinate projectedNonzero
      1 128 (by decide)
    rw [ladder]
    simpa only [one_nsmul, projectedCoordinate, Option.getD_some]
      using projectedNonzero

theorem probe11 : PrimeProbe 6 173527332646559565669040569905840307859 11 := by
  apply prime_probe_of_exact_projection twistSeed6 6 173527332646559565669040569905840307859 11
  · exact twistSeed6_coordinate
  · decide
  · exact twistSeed6_rejected_base
  · exact Cryptopals.ConcreteChallenge60TwistProjection11.seed6_projection11_coordinate
  · exact Cryptopals.ConcreteChallenge60TwistProjection11.seed6_projection11_exact_order
  · decide
  · decide
  · decide

theorem probe107 : PrimeProbe 6 215154098129284057249603159073175023533 107 := by
  apply prime_probe_of_exact_projection twistSeed6 6 215154098129284057249603159073175023533 107
  · exact twistSeed6_coordinate
  · decide
  · exact twistSeed6_rejected_base
  · exact Cryptopals.ConcreteChallenge60TwistProjection107.seed6_projection107_coordinate
  · exact Cryptopals.ConcreteChallenge60TwistProjection107.seed6_projection107_exact_order
  · decide
  · decide
  · decide

theorem probe197 : PrimeProbe 6 52396524416597651409496864644031797999 197 := by
  apply prime_probe_of_exact_projection twistSeed6 6 52396524416597651409496864644031797999 197
  · exact twistSeed6_coordinate
  · decide
  · exact twistSeed6_rejected_base
  · exact Cryptopals.ConcreteChallenge60TwistProjection197.seed6_projection197_coordinate
  · exact Cryptopals.ConcreteChallenge60TwistProjection197.seed6_projection197_exact_order
  · decide
  · decide
  · decide

theorem probe1621 : PrimeProbe 6 130899696053598384967121774002506011072 1621 := by
  apply prime_probe_of_exact_projection twistSeed6 6 130899696053598384967121774002506011072 1621
  · exact twistSeed6_coordinate
  · decide
  · exact twistSeed6_rejected_base
  · exact Cryptopals.ConcreteChallenge60TwistProjection1621.seed6_projection1621_coordinate
  · exact Cryptopals.ConcreteChallenge60TwistProjection1621.seed6_projection1621_exact_order
  · decide
  · decide
  · decide

theorem probe105143 : PrimeProbe 6 40849869740882110723072970343589825 105143 := by
  apply prime_probe_of_exact_projection twistSeed6 6 40849869740882110723072970343589825 105143
  · exact twistSeed6_coordinate
  · decide
  · exact twistSeed6_rejected_base
  · exact Cryptopals.ConcreteChallenge60TwistProjection105143.seed6_projection105143_coordinate
  · exact Cryptopals.ConcreteChallenge60TwistProjection105143.seed6_projection105143_exact_order
  · decide
  · decide
  · decide

theorem probe405373 : PrimeProbe 6 180463862953742215773752531127002241311 405373 := by
  apply prime_probe_of_exact_projection twistSeed6 6 180463862953742215773752531127002241311 405373
  · exact twistSeed6_coordinate
  · decide
  · exact twistSeed6_rejected_base
  · exact Cryptopals.ConcreteChallenge60TwistProjection405373.seed6_projection405373_coordinate
  · exact Cryptopals.ConcreteChallenge60TwistProjection405373.seed6_projection405373_exact_order
  · decide
  · decide
  · decide

theorem probe2323367 : PrimeProbe 6 221386548360177329638911329950626002622 2323367 := by
  apply prime_probe_of_exact_projection twistSeed6 6 221386548360177329638911329950626002622 2323367
  · exact twistSeed6_coordinate
  · decide
  · exact twistSeed6_rejected_base
  · exact Cryptopals.ConcreteChallenge60TwistProjection2323367.seed6_projection2323367_coordinate
  · exact Cryptopals.ConcreteChallenge60TwistProjection2323367.seed6_projection2323367_exact_order
  · decide
  · decide
  · decide

/-- The combined-order query uses the host's separate search seed `1000`.
    Its projected point is nonzero and annihilated by the full attack modulus.
    `ConcreteChallenge60TwistCombinedExact` proves its exact order. -/
theorem combined_probe_period :
    (¬ ∃ y : F, y ^ 2 = rhs 534 1000) ∧
    hostLadderX (534 : F) 1000
      (twistOrder / 37220200115549684379403037) 128 =
        215088489666258238760691880172832029182 ∧
    hostLadderX (534 : F) 215088489666258238760691880172832029182
      37220200115549684379403037 128 = 0 := by
  refine ⟨twistSeed1000_rejected_base, ?_, ?_⟩
  · have ladder := host_twist_ladder_all_bounded 1000 twistSeed1000
      twistSeed1000_coordinate (by decide)
      (twistOrder / 37220200115549684379403037) 128 (by decide)
    simpa only [Cryptopals.ConcreteChallenge60TwistProjectionCombined.seed1000_projection_coordinate,
      Option.getD_some] using ladder
  · have ladder := host_twist_ladder_all_bounded
      215088489666258238760691880172832029182
      Cryptopals.ConcreteChallenge60TwistProjectionCombined.combinedProjected
      Cryptopals.ConcreteChallenge60TwistProjectionCombined.combinedProjected_coordinate
      (by decide) 37220200115549684379403037 128 (by decide)
    rw [Cryptopals.ConcreteChallenge60TwistProjectionCombined.combinedProjected_period]
      at ladder
    simpa [groupU, shortGroupX] using ladder

end Cryptopals.ConcreteChallenge60TwistSearch
