import SEAAtkinHostTrace
import SEAAtkinEarlyReject
import SEAAtkinManualDivisors

set_option autoImplicit false

/-! The accepted-return branch of the Python/C# Atkin equal-factor-degree
controller, expressed over the proved low-first source arrays. The list
scan preserves the hosts' early `None` on a failed proper-suborder gcd.
This is a functional source model, not a language-runtime semantics proof. -/
namespace Cryptopals.SEAAtkinDegreeController

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAAtkinSourceCache SEAAtkinFastCacheAgreement
open SEAAtkinCandidateScan SEAAtkinGuardedTrace
open SEAAtkinFiberInput SEAAtkinGcdCheck
open SEAAtkinManualDivisors

def orderList (ell : Nat) : List Nat :=
  (List.range ell).map (· + 2)

theorem mem_order_list_iff (ell order : Nat) :
    order ∈ orderList ell ↔ 2 ≤ order ∧ order ≤ ell + 1 := by
  constructor
  · intro member
    obtain ⟨index, bound, equal⟩ := List.mem_map.mp member
    have indexBound := List.mem_range.mp bound
    dsimp [orderList] at member
    omega
  · rintro ⟨lower, upper⟩
    apply List.mem_map.mpr
    refine ⟨order - 2, List.mem_range.mpr (by omega), ?_⟩
    omega

def properGuard (p : Nat) [Fact (Nat.Prime p)]
    (cells : List Int) (power : Nat → List Int) (order : Nat) : Prop :=
  ∀ q ∈ primeDivisors order,
    (sourceMonicGcd p cells
      (sourceIntegerAdd p (power (order / q))
        (sourceIntegerNeg p [0, 1]))).length = 1

noncomputable def scanOrders (p ell : Nat) [Fact (Nat.Prime p)]
    (cells : List Int) (power : Nat → List Int) :
    List Nat → Option Nat
  | [] => none
  | order :: rest => by
      classical
      exact if (ell + 1) % order = 0 ∧ power order = [0, 1] then
        if properGuard p cells power order then some order else none
      else scanOrders p ell cells power rest

theorem scan_some (p ell : Nat) [Fact (Nat.Prime p)]
    (cells : List Int) (power : Nat → List Int)
    (orders : List Nat) (result : Nat)
    (accepted : scanOrders p ell cells power orders = some result) :
    result ∈ orders ∧ (ell + 1) % result = 0 ∧
      power result = [0, 1] ∧ properGuard p cells power result := by
  induction orders with
  | nil => simp [scanOrders] at accepted
  | cons order rest ih =>
      by_cases candidate : (ell + 1) % order = 0 ∧
          power order = [0, 1]
      · by_cases proper : properGuard p cells power order
        · have equal : order = result := by
            simpa [scanOrders, candidate, proper] using accepted
          subst result
          exact ⟨by simp, candidate.1, candidate.2, proper⟩
        · simp [scanOrders, candidate, proper] at accepted
      · have tail : scanOrders p ell cells power rest =
            some result := by
            simpa [scanOrders, candidate] using accepted
        obtain ⟨member, divides, powerEq, proper⟩ := ih tail
        exact ⟨by simp [member], divides, powerEq, proper⟩

theorem proper_guard_all_primes (p : Nat) [Fact (Nat.Prime p)]
    (cells : List Int) (power : Nat → List Int)
    (order : Nat) (positive : 0 < order)
    (guard : properGuard p cells power order) :
    ∀ q : Nat, Nat.Prime q → q ∣ order →
      (sourceMonicGcd p cells
        (sourceIntegerAdd p (power (order / q))
          (sourceIntegerNeg p [0, 1]))).length = 1 := by
  intro q prime divides
  exact guard q ((mem_prime_divisors_iff order q positive).mpr
    ⟨prime, divides⟩)

theorem proper_guard_iff_prime_factors (p : Nat) [Fact (Nat.Prime p)]
    (cells : List Int) (power : Nat → List Int)
    (order : Nat) (positive : 0 < order) :
    properGuard p cells power order ↔
      (∀ q ∈ order.primeFactors,
        (sourceMonicGcd p cells
          (sourceIntegerAdd p (power (order / q))
            (sourceIntegerNeg p [0, 1]))).length = 1) := by
  constructor
  · intro guard q member
    obtain ⟨prime, divides, _⟩ := Nat.mem_primeFactors.mp member
    exact guard q ((mem_prime_divisors_iff order q positive).mpr
      ⟨prime, divides⟩)
  · intro guard q member
    obtain ⟨prime, divides⟩ :=
      (mem_prime_divisors_iff order q positive).mp member
    exact guard q (Nat.mem_primeFactors.mpr
      ⟨prime, divides, by omega⟩)

noncomputable def degreeModel (p ell : Nat) [Fact (Nat.Prime p)]
    (cells seed : List Int) (power : Nat → List Int) : Option Nat :=
  if cells.length = ell + 2 ∧ cells.getLast? = some 1 then
    if (sourceMonicGcd p cells
        (SchoofIntegerCertificate.integerDerivative p cells)).length = 1 then
      if (sourceMonicGcd p cells
          (sourceIntegerAdd p seed
            (sourceIntegerNeg p [0, 1]))).length = 1 then
        scanOrders p ell cells power (orderList ell)
      else none
    else none
  else none

noncomputable def sourceDegreeModel (p ell : Nat) [Fact (Nat.Prime p)]
    (cells : List Int) : Option Nat :=
  degreeModel p ell cells
    (sourceTower p cells.dropLast 0)
    (sourcePower p cells.dropLast)

noncomputable def fastDegreeModel (p ell : Nat) [Fact (Nat.Prime p)]
    (cells : List Int) : Option Nat :=
  degreeModel p ell cells
    (SEAAtkinFastInitialPower.fastPowerX p cells.dropLast [1] p)
    (fastPower p cells.dropLast [1])

theorem fast_degree_model_eq_source (p ell : Nat)
    [Fact (Nat.Prime p)] (cells : List Int) :
    fastDegreeModel p ell cells = sourceDegreeModel p ell cells := by
  have seed :
      SEAAtkinFastInitialPower.fastPowerX p cells.dropLast [1] p =
        sourceTower p cells.dropLast 0 := by
    exact SEAAtkinFastInitialPower.fast_power_x_initial_cache
      p cells.dropLast p
  have power : fastPower p cells.dropLast [1] =
      sourcePower p cells.dropLast := by
    funext n
    exact fast_power_initial_cache_eq_source p cells.dropLast n
  simp only [fastDegreeModel, sourceDegreeModel, seed, power]

theorem source_degree_some (p ell : Nat) [Fact (Nat.Prime p)]
    (cells : List Int) (order : Nat)
    (accepted : sourceDegreeModel p ell cells = some order) :
    cells.length = ell + 2 ∧ cells.getLast? = some 1 ∧
      (sourceMonicGcd p cells
        (SchoofIntegerCertificate.integerDerivative p cells)).length = 1 ∧
      1 < order ∧ (ell + 1) % order = 0 ∧
      sourcePower p cells.dropLast order = [0, 1] ∧
      (∀ q : Nat, Nat.Prime q → q ∣ order →
        (sourceMonicGcd p cells
          (sourceIntegerAdd p
            (sourcePower p cells.dropLast (order / q))
            (sourceIntegerNeg p [0, 1]))).length = 1) := by
  classical
  by_cases shape : cells.length = ell + 2 ∧
      cells.getLast? = some 1
  · by_cases squarefree : (sourceMonicGcd p cells
        (SchoofIntegerCertificate.integerDerivative p cells)).length = 1
    · by_cases initial : (sourceMonicGcd p cells
          (sourceIntegerAdd p (sourceTower p cells.dropLast 0)
            (sourceIntegerNeg p [0, 1]))).length = 1
      · have found : scanOrders p ell cells
            (sourcePower p cells.dropLast) (orderList ell) =
            some order := by
          simpa [sourceDegreeModel, degreeModel, shape,
            squarefree, initial] using accepted
        obtain ⟨member, divisible, observed, proper⟩ :=
          scan_some p ell cells (sourcePower p cells.dropLast)
            (orderList ell) order found
        have lower := (mem_order_list_iff ell order).mp member |>.1
        refine ⟨shape.1, shape.2, squarefree, by omega,
          divisible, observed, ?_⟩
        exact proper_guard_all_primes p cells
          (sourcePower p cells.dropLast) order (by omega) proper
      · simp [sourceDegreeModel, degreeModel, shape,
          squarefree, initial] at accepted
    · simp [sourceDegreeModel, degreeModel, shape,
        squarefree] at accepted
  · simp [sourceDegreeModel, degreeModel, shape] at accepted

theorem source_degree_return_root_orbit
    (p ell : Nat) [Fact (Nat.Prime p)]
    (cells : List Int) (order : Nat)
    (accepted : sourceDegreeModel p ell cells = some order)
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (root : K)
    (rootOfFiber : aeval root
      (fromCoefficients (castCoefficients p cells)) = 0) :
    Function.minimalPeriod (fun x : K => x ^ Nat.card (ZMod p)) root =
      order := by
  obtain ⟨length, last, _, _, _, observed, properChecks⟩ :=
    source_degree_some p ell cells order accepted
  let low := cells.dropLast
  let fiber := fromCoefficients (castCoefficients p cells)
  obtain ⟨split, monic, _, lowLength, lowDenotation⟩ :=
    accepted_fiber_cells p ell cells length last
  have fiberDenotation :
      fromCoefficients (castCoefficients p (low ++ [1])) = fiber := by
    rw [← split]
  have proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (fromCoefficients (castCoefficients p
          (sourcePower p low (order / q))) - X)) := by
    intro q prime divides
    let difference := sourceIntegerAdd p (sourcePower p low (order / q))
      (sourceIntegerNeg p [0, 1])
    have denotation :
        fromCoefficients (castCoefficients p difference) =
          fromCoefficients (castCoefficients p
            (sourcePower p low (order / q))) - X := by
      dsimp [difference]
      rw [sourceIntegerAdd_correct, sourceIntegerNeg_correct]
      simp [castCoefficients, fromCoefficients_cons,
        fromCoefficients_empty]
      ring
    have unit := (source_gcd_length_one_iff_coprime p cells difference).mp
      (properChecks q prime divides)
    simpa only [fiber, denotation] using unit
  exact SEAAtkinSourceCache.checked_source_root_has_exact_frobenius_orbit
    p K fiber low monic lowLength lowDenotation fiberDenotation root
    rootOfFiber order observed proper

theorem fast_degree_return_root_orbit
    (p ell : Nat) [Fact (Nat.Prime p)]
    (cells : List Int) (order : Nat)
    (accepted : fastDegreeModel p ell cells = some order)
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (root : K)
    (rootOfFiber : aeval root
      (fromCoefficients (castCoefficients p cells)) = 0) :
    Function.minimalPeriod (fun x : K => x ^ Nat.card (ZMod p)) root =
      order := by
  have sourceAccepted : sourceDegreeModel p ell cells = some order := by
    rwa [fast_degree_model_eq_source] at accepted
  exact source_degree_return_root_orbit p ell cells order sourceAccepted
    K root rootOfFiber

theorem source_degree_return_retains_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (cells : List Int) (order : Nat)
    (accepted : sourceDegreeModel p ell cells = some order)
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
  obtain ⟨length, last, squarefree, orderGreaterOne,
    _, observed, proper⟩ := source_degree_some p ell cells order accepted
  exact accepted_host_checks_retain_actual_trace
    p ell K cells length last order orderGreaterOne
    observed squarefree proper a b c d direction
    determinantNonzero ellGreaterTwo etaValue norm frobeniusStep

theorem fast_degree_return_retains_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (cells : List Int) (order : Nat)
    (accepted : fastDegreeModel p ell cells = some order)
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
  have sourceAccepted : sourceDegreeModel p ell cells = some order := by
    rwa [fast_degree_model_eq_source] at accepted
  exact source_degree_return_retains_actual_trace
    p ell K cells order sourceAccepted a b c d direction
    determinantNonzero ellGreaterTwo etaValue norm frobeniusStep

end Cryptopals.SEAAtkinDegreeController
