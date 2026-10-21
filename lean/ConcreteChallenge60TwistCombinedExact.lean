import ConcreteChallenge60TwistCombinedOrder11
import ConcreteChallenge60TwistCombinedOrder107
import ConcreteChallenge60TwistCombinedOrder197
import ConcreteChallenge60TwistCombinedOrder1621
import ConcreteChallenge60TwistCombinedOrder105143
import ConcreteChallenge60TwistCombinedOrder405373
import ConcreteChallenge60TwistCombinedOrder2323367
import ConcreteChallenge60TwistSearch

/-! The actual combined-query point has exact order equal to the complete
    seven-prime attack modulus, without a probabilistic search premise. -/
namespace Cryptopals.ConcreteChallenge60TwistCombinedExact

open Cryptopals.ConcreteChallenge60TwistProjectionCombined
open Cryptopals.ConcreteChallenge60TwistSearch
open Cryptopals.ConcreteChallenge60TwistScalar
open Cryptopals.ConcreteCurve
open Cryptopals.MontgomeryLadder
open Cryptopals.QuadraticTwistCount
open Cryptopals.QuadraticTwistLadder
open Cryptopals.QuadraticTwistProjective

set_option maxRecDepth 100000
set_option maxHeartbeats 0

private abbrev Twist := shortCurve (shortA (178 : F) * 2 ^ 2)
  (shortB (178 : F) * 2 ^ 3)

theorem attack_prime_factor_cases (q : Nat) (hq : q.Prime)
    (hdiv : q ∣ 37220200115549684379403037) :
    q = 11 ∨ q = 107 ∨ q = 197 ∨ q = 1621 ∨
      q = 105143 ∨ q = 405373 ∨ q = 2323367 := by
  have factor : (37220200115549684379403037 : Nat) =
      ([11, 107, 197, 1621, 105143, 405373, 2323367] : List Nat).prod := by
    decide
  have primes : ∀ r ∈
      ([11, 107, 197, 1621, 105143, 405373, 2323367] : List Nat),
      Prime r := by
    intro r member
    simp only [List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals first
      | exact (show Nat.Prime 11 by norm_num).prime
      | exact (show Nat.Prime 107 by norm_num).prime
      | exact (show Nat.Prime 197 by norm_num).prime
      | exact (show Nat.Prime 1621 by norm_num).prime
      | exact (show Nat.Prime 105143 by norm_num).prime
      | exact (show Nat.Prime 405373 by norm_num).prime
      | exact (show Nat.Prime 2323367 by norm_num).prime
  have member : q ∈
      ([11, 107, 197, 1621, 105143, 405373, 2323367] : List Nat) :=
    mem_list_primes_of_dvd_prod hq.prime primes (factor ▸ hdiv)
  simpa only [List.mem_cons, List.not_mem_nil, or_false] using member

theorem combinedProjected_exact_order :
    addOrderOf combinedProjected = 37220200115549684379403037 := by
  apply addOrderOf_eq_of_nsmul_and_div_prime_nsmul
    (by decide) combinedProjected_period
  intro q hq hdiv
  rcases attack_prime_factor_cases q hq hdiv with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals first
    | exact Cryptopals.ConcreteChallenge60TwistCombinedOrder11.exponent_nonzero
    | exact Cryptopals.ConcreteChallenge60TwistCombinedOrder107.exponent_nonzero
    | exact Cryptopals.ConcreteChallenge60TwistCombinedOrder197.exponent_nonzero
    | exact Cryptopals.ConcreteChallenge60TwistCombinedOrder1621.exponent_nonzero
    | exact Cryptopals.ConcreteChallenge60TwistCombinedOrder105143.exponent_nonzero
    | exact Cryptopals.ConcreteChallenge60TwistCombinedOrder405373.exponent_nonzero
    | exact Cryptopals.ConcreteChallenge60TwistCombinedOrder2323367.exponent_nonzero

theorem host_nonzero_of_endpoint (q : Nat) (endpoint : Twist.Point)
    (relation : (37220200115549684379403037 / q : Nat) •
      combinedProjected = endpoint)
    (endpointNonzero : (groupU (178 : F) 2 endpoint).getD 0 ≠ 0)
    (bounded : 37220200115549684379403037 / q < 2 ^ 128) :
    hostLadderX (534 : F) 215088489666258238760691880172832029182
      (37220200115549684379403037 / q) 128 ≠ 0 := by
  have ladder := host_twist_ladder_all_bounded
    215088489666258238760691880172832029182
    combinedProjected combinedProjected_coordinate (by decide)
    (37220200115549684379403037 / q) 128 bounded
  rw [ladder, relation]
  exact endpointNonzero

theorem host_divisor11_nonzero :
    hostLadderX (534 : F) 215088489666258238760691880172832029182
      (37220200115549684379403037 / 11) 128 ≠ 0 :=
  host_nonzero_of_endpoint 11
    Cryptopals.ConcreteChallenge60TwistCombinedOrder11.endpoint
    Cryptopals.ConcreteChallenge60TwistCombinedOrder11.exponent_relation
    Cryptopals.ConcreteChallenge60TwistCombinedOrder11.endpoint_coordinate_nonzero
    (by decide)

theorem host_divisor107_nonzero :
    hostLadderX (534 : F) 215088489666258238760691880172832029182
      (37220200115549684379403037 / 107) 128 ≠ 0 :=
  host_nonzero_of_endpoint 107
    Cryptopals.ConcreteChallenge60TwistCombinedOrder107.endpoint
    Cryptopals.ConcreteChallenge60TwistCombinedOrder107.exponent_relation
    Cryptopals.ConcreteChallenge60TwistCombinedOrder107.endpoint_coordinate_nonzero
    (by decide)

theorem host_divisor197_nonzero :
    hostLadderX (534 : F) 215088489666258238760691880172832029182
      (37220200115549684379403037 / 197) 128 ≠ 0 :=
  host_nonzero_of_endpoint 197
    Cryptopals.ConcreteChallenge60TwistCombinedOrder197.endpoint
    Cryptopals.ConcreteChallenge60TwistCombinedOrder197.exponent_relation
    Cryptopals.ConcreteChallenge60TwistCombinedOrder197.endpoint_coordinate_nonzero
    (by decide)

theorem host_divisor1621_nonzero :
    hostLadderX (534 : F) 215088489666258238760691880172832029182
      (37220200115549684379403037 / 1621) 128 ≠ 0 :=
  host_nonzero_of_endpoint 1621
    Cryptopals.ConcreteChallenge60TwistCombinedOrder1621.endpoint
    Cryptopals.ConcreteChallenge60TwistCombinedOrder1621.exponent_relation
    Cryptopals.ConcreteChallenge60TwistCombinedOrder1621.endpoint_coordinate_nonzero
    (by decide)

theorem host_divisor105143_nonzero :
    hostLadderX (534 : F) 215088489666258238760691880172832029182
      (37220200115549684379403037 / 105143) 128 ≠ 0 :=
  host_nonzero_of_endpoint 105143
    Cryptopals.ConcreteChallenge60TwistCombinedOrder105143.endpoint
    Cryptopals.ConcreteChallenge60TwistCombinedOrder105143.exponent_relation
    Cryptopals.ConcreteChallenge60TwistCombinedOrder105143.endpoint_coordinate_nonzero
    (by decide)

theorem host_divisor405373_nonzero :
    hostLadderX (534 : F) 215088489666258238760691880172832029182
      (37220200115549684379403037 / 405373) 128 ≠ 0 :=
  host_nonzero_of_endpoint 405373
    Cryptopals.ConcreteChallenge60TwistCombinedOrder405373.endpoint
    Cryptopals.ConcreteChallenge60TwistCombinedOrder405373.exponent_relation
    Cryptopals.ConcreteChallenge60TwistCombinedOrder405373.endpoint_coordinate_nonzero
    (by decide)

theorem host_divisor2323367_nonzero :
    hostLadderX (534 : F) 215088489666258238760691880172832029182
      (37220200115549684379403037 / 2323367) 128 ≠ 0 :=
  host_nonzero_of_endpoint 2323367
    Cryptopals.ConcreteChallenge60TwistCombinedOrder2323367.endpoint
    Cryptopals.ConcreteChallenge60TwistCombinedOrder2323367.exponent_relation
    Cryptopals.ConcreteChallenge60TwistCombinedOrder2323367.endpoint_coordinate_nonzero
    (by decide)

/-- The first combined search input satisfies every x-only host acceptance
    test, including the seven prime-divisor checks for exact order. -/
theorem combined_host_probe_valid :
    (¬ ∃ y : F, y ^ 2 = rhs 534 1000) ∧
    (215088489666258238760691880172832029182 : F) ≠ 0 ∧
    hostLadderX (534 : F) 1000
      (233970423115425145549737651362517029924 /
        37220200115549684379403037) 128 =
          215088489666258238760691880172832029182 ∧
    hostLadderX (534 : F) 215088489666258238760691880172832029182
      37220200115549684379403037 128 = 0 ∧
    ∀ q : Nat, q.Prime → q ∣ 37220200115549684379403037 →
      hostLadderX (534 : F) 215088489666258238760691880172832029182
        (37220200115549684379403037 / q) 128 ≠ 0 := by
  refine ⟨combined_probe_period.1, by decide,
    combined_probe_period.2.1, combined_probe_period.2.2, ?_⟩
  intro q hq hdiv
  rcases attack_prime_factor_cases q hq hdiv with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact host_divisor11_nonzero
  · exact host_divisor107_nonzero
  · exact host_divisor197_nonzero
  · exact host_divisor1621_nonzero
  · exact host_divisor105143_nonzero
  · exact host_divisor405373_nonzero
  · exact host_divisor2323367_nonzero

end Cryptopals.ConcreteChallenge60TwistCombinedExact
