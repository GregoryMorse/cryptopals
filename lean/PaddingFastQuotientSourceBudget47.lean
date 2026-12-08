import PaddingFastQuotientSigned47
import PaddingFastQuotientDepth47
import Mathlib.Data.Nat.Size

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingFastQuotientSourceBudget47

open Cryptopals.PaddingFastQuotientWindow47
open Cryptopals.PaddingFastQuotientDepth47
open Cryptopals.PaddingFastQuotientSigned47
open Cryptopals.PaddingSourceSeek

/-- The source's `3b` quotient scan has an extensionally equal bisection result
    whose number of exact Euclidean range counts is logarithmic in `3b`. -/
theorem source_seek_logarithmic_count_calls
    (lower upper modulus b first : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    (seek ((lower : Int), (upper : Int)) (modulus : Int)
      (b : Int) (first : Int) (3 * (b : Int)).toNat).answer =
        some (((findFirstWithCalls lower upper modulus b first
          (first + 3 * b)).1 : Nat) : Int) ∧
      (findFirstWithCalls lower upper modulus b first
        (first + 3 * b)).2 ≤ (3 * b).size + 1 := by
  have equivalent := fast_first_eq_three_b_seek lower upper modulus b first
    positiveB positiveModulus domain
  have value := find_first_with_calls_value lower upper modulus b first
    (first + 3 * b)
  have callBound := find_first_with_calls_bound lower upper modulus b
    (3 * b).size first (first + 3 * b) (by
      have size := Nat.lt_size_self (3 * b)
      omega)
  rw [← value] at equivalent
  exact ⟨equivalent, callBound⟩

end Cryptopals.PaddingFastQuotientSourceBudget47
