import Fault66IntegerPointLift
import TonelliNaturalComplete66

set_option autoImplicit false
set_option maxRecDepth 10000

namespace Cryptopals.Fault66PointLiftFromInteger66

open Cryptopals.ConcreteCurve Cryptopals.FaultOracle
open Cryptopals.Fault66IntegerRhs Cryptopals.Fault66IntegerPointLift
open Cryptopals.TonelliNaturalLoop66 Cryptopals.ModularArithmetic
open Cryptopals.TonelliNaturalComplete66

private abbrev prime : Nat := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime prime) :=
  ⟨PrattField.published_field_prime_literal⟩

/-- On a nonzero square RHS, the integer Tonelli route returns the canonical
    ordinate and the source-shaped point lift denotes the specified curve
    point. The literal host-language source correspondence is separate. -/
theorem integer_root_yields_point (x budget : Nat)
    (enough : prime - 2 ≤ budget)
    (rhsNonzero : rhsReduced (x % prime) ≠ 0)
    (square : ∃ root : F,
      root * root = ((rhsReduced (x % prime) : Nat) : F)) :
    ∃ odd exponent candidate result : Nat,
      runFuelNat prime exponent
        (powMod (rhsReduced (x % prime)) ((odd + 1) / 2) prime)
        (powMod (rhsReduced (x % prime)) odd prime)
        (powMod candidate odd prime)
        exponent = some result ∧
      result < prime ∧
      ∃ onCurve : (curve 11279326).Equation ((x % prime : Nat) : F)
          (((min result (prime - result) : Nat) : F)),
        canonicalPointFromX x =
          some (.some ((x % prime : Nat) : F)
            (((min result (prime - result) : Nat) : F))
            ((curve 11279326).equation_iff_nonsingular.mp onCurve)) := by
  have oddPrime : prime ≠ 2 := by decide
  have rhsBound : rhsReduced (x % prime) < prime :=
    rhs_reduced_bound (x % prime)
  obtain ⟨odd, exponent, candidate, result, _, _, _, _, _, _, computed,
    resultBound, canonical⟩ :=
    complete_integer_root prime oddPrime (rhsReduced (x % prime))
      budget rhsBound rhsNonzero square enough
  obtain ⟨onCurve, point⟩ :=
    point_of_integer_root_certificate_normalized x
      (min result (prime - result)) canonical.symm
  exact ⟨odd, exponent, candidate, result, computed, resultBound,
    onCurve, point⟩

/-- The zero RHS branch returns the unique ordinate zero at the normalized
    abscissa. -/
theorem integer_zero_rhs_yields_point (x : Nat)
    (rhsZero : rhsReduced (x % prime) = 0) :
    ∃ onCurve : (curve 11279326).Equation ((x % prime : Nat) : F) (0 : F),
      canonicalPointFromX x = some (.some ((x % prime : Nat) : F) 0
        ((curve 11279326).equation_iff_nonsingular.mp onCurve)) := by
  have cert : canonicalSquareRoot prime
      ((rhsReduced (x % prime) : Nat) : F) = some (0 : F) := by
    rw [rhsZero]
    exact TonelliNaturalComplete66.zero_branch prime
  exact point_of_integer_root_certificate_normalized x 0 cert

end Cryptopals.Fault66PointLiftFromInteger66
