import TonelliNaturalLoop66
import TonelliHostMathematics66

set_option autoImplicit false

namespace Cryptopals.TonelliNaturalComplete66

open Cryptopals.TonelliNaturalLoop66 Cryptopals.TonelliRepeatedSquare66
open Cryptopals.TonelliIntegerStep66 Cryptopals.TonelliHostMathematics66
open Cryptopals.ModularArithmetic Cryptopals.FaultOracle
open Cryptopals.OddPrimeManualLegendre66

/-- The early zero return is already the canonical root. -/
theorem zero_branch (p : Nat) [Fact p.Prime] :
    canonicalSquareRoot p (0 : ZMod p) = some 0 :=
  canonical_square_root_of_solution p 0 0 (by simp) (by simp)

/-- On every odd prime, the handwritten Legendre result marks a nonsquare,
    and the canonical specification has no root to return. -/
theorem nonsquare_branch (p : Nat) [Fact p.Prime]
    (oddPrime : p ≠ 2) (value : Nat) (bound : value < p)
    (nonsquare : ¬∃ root : ZMod p,
      root * root = (value : ZMod p)) :
    powMod value ((p - 1) / 2) p = p - 1 ∧
      canonicalSquareRoot p (value : ZMod p) = none := by
  have valueVal : (value : ZMod p).val = value :=
    ZMod.val_natCast_of_lt bound
  constructor
  · simpa only [valueVal] using
      symbol_of_nonsquare p oddPrime (value : ZMod p) nonsquare
  · cases found : canonicalSquareRoot p (value : ZMod p) with
    | none => rfl
    | some root =>
        exact False.elim (nonsquare ⟨root,
          canonical_square_root_sound p (value : ZMod p) root found⟩)

/-- Both elements of the two-element field are their own canonical roots,
    matching the routine's immediate `prime == 2` return. -/
theorem two_branch (value : ZMod 2) :
    canonicalSquareRoot 2 value = some value := by
  fin_cases value
  · exact canonical_square_root_of_solution 2 0 0 (by decide) (by decide)
  · exact canonical_square_root_of_solution 2 1 1 (by decide) (by decide)

/-- Integer-level mathematical route for every nonzero square in an odd
    prime field. The finite scan, factorization, handwritten powers, guarded
    integer loops, and integer sign choice agree with the canonical answer.
    Literal Python/C# AST correspondence remains a separate obligation. -/
theorem complete_integer_root (p : Nat) [Fact p.Prime]
    (oddPrime : p ≠ 2) (value budget : Nat)
    (valueBound : value < p) (valueNonzero : value ≠ 0)
    (square : ∃ root : ZMod p,
      root * root = (value : ZMod p))
    (enough : p - 2 ≤ budget) :
    ∃ odd exponent candidate result : Nat,
      0 < exponent ∧ odd % 2 = 1 ∧
      p - 1 = odd * 2 ^ exponent ∧
      2 ≤ candidate ∧ candidate < p ∧ candidate - 1 ≤ budget ∧
      runFuelNat p exponent
        (powMod value ((odd + 1) / 2) p)
        (powMod value odd p)
        (powMod candidate odd p)
        exponent = some result ∧
      result < p ∧
      some (((min result (p - result) : Nat) : ZMod p)) =
        canonicalSquareRoot p (value : ZMod p) := by
  have valueVal : (value : ZMod p).val = value :=
    ZMod.val_natCast_of_lt valueBound
  have fieldNonzero : (value : ZMod p) ≠ 0 := by
    intro zero
    have values := congrArg ZMod.val zero
    have natZero : value = 0 := by
      simpa only [valueVal, ZMod.val_zero] using values
    exact valueNonzero natZero
  obtain ⟨odd, exponent, positive, oddOdd, decomposition,
    candidate, lower, upper, attempts, _, _, fieldResult,
    fieldPath, canonical⟩ :=
    odd_prime_manual_root p oddPrime (value : ZMod p) budget
      enough fieldNonzero square
  rw [valueVal] at fieldPath
  obtain ⟨rootBound, residueBound, factorBound⟩ :=
    integer_initial_bounded p value candidate odd
  have mapped : Option.map (fun result : Nat => (result : ZMod p))
      (runFuelNat p exponent
        (powMod value ((odd + 1) / 2) p)
        (powMod value odd p)
        (powMod candidate odd p) exponent) = some fieldResult := by
    calc
      _ = runFuel exponent
          ((powMod value ((odd + 1) / 2) p : Nat) : ZMod p)
          ((powMod value odd p : Nat) : ZMod p)
          ((powMod candidate odd p : Nat) : ZMod p)
          exponent :=
        runFuelNat_refines p exponent _ _ _ exponent
          rootBound residueBound factorBound
      _ = some fieldResult :=
        runFuel_of_Run _ _ _ exponent fieldResult fieldPath exponent (le_refl _)
  cases naturalRun : runFuelNat p exponent
      (powMod value ((odd + 1) / 2) p)
      (powMod value odd p)
      (powMod candidate odd p) exponent with
  | none =>
      simp only [naturalRun, Option.map_none] at mapped
      cases mapped
  | some result =>
      have castResult : (result : ZMod p) = fieldResult := by
        simpa only [naturalRun, Option.map_some, Option.some.injEq]
          using mapped
      have resultBound : result < p :=
        runFuelNat_result_bounded p exponent _ _ _ exponent result
          rootBound residueBound factorBound naturalRun
      refine ⟨odd, exponent, candidate, result, positive, oddOdd,
        decomposition, lower, upper, attempts, naturalRun,
        resultBound, ?_⟩
      rw [natural_min_cast p result resultBound, castResult]
      exact canonical

end Cryptopals.TonelliNaturalComplete66
