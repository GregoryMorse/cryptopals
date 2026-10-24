import DdfCachedState63

set_option autoImplicit false

/-! The exact-quotient remainder guard used by the coefficient-list loop.
Actual gcd divisibility proves that this error branch cannot fire. -/
namespace Cryptopals.DdfCachedExactDivision63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD
open DdfCachedState63 DdfCachedArithmetic63

abbrev Word := GF128Bit.Word

def exactQuotient (value divisor : List Word) (nonempty : trimWords divisor ≠ []) : Option (List Word) :=
  let result := divideWords value divisor nonempty
  if result.2 = [] then some result.1 else none

theorem exactQuotient_of_dvd (value divisor : List Word) (nonempty : trimWords divisor ≠ [])
    (divides : denote divisor ∣ denote value) :
    exactQuotient value divisor nonempty = some (divideWords value divisor nonempty).1 := by
  have remainder := (divideWords_exact_of_dvd value divisor nonempty divides).1
  simp only [exactQuotient, remainder, ite_true]

theorem layer_divides (state : State) : denote (layer state) ∣ denote state.algebra.current :=
  (monicGcdWords_universal state.algebra.current
    (addWords (advance state.algebra.current state.algebra.currentNonempty state.cached) [0, 1])).1

theorem layer_remainder_empty (state : State) :
    (divideWords state.algebra.current (layer state) (layer_nonempty state)).2 = [] :=
  (divideWords_exact_of_dvd state.algebra.current (layer state) (layer_nonempty state) (layer_divides state)).1

theorem source_checked_quotient (state : State) (nonunit : layer state ≠ [1]) :
    exactQuotient state.algebra.current (layer state) (layer_nonempty state) = some (nextCurrent state) := by
  rw [exactQuotient_of_dvd _ _ _ (layer_divides state)]
  simp only [nextCurrent, nonunit, ite_false]

end Cryptopals.DdfCachedExactDivision63
