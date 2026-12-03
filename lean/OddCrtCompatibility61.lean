import GeneratedRSA61SelectedGcd
import Mathlib.Data.Int.DivMod

set_option autoImplicit false
set_option Elab.async false

/-! Odd local logarithms satisfy the generalized-CRT compatibility
check at the exactly-two gcd of the selected prime predecessors. -/
namespace Cryptopals.OddCrtCompatibility61

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61SelectedGcd

theorem odd_difference_mod_two (left right : Nat)
    (leftOdd : left % 2 = 1) (rightOdd : right % 2 = 1) :
    ((right : Int) - (left : Int)) % 2 = 0 := by
  have leftInt : (left : Int) % 2 = 1 := by
    exact_mod_cast leftOdd
  have rightInt : (right : Int) % 2 = 1 := by
    exact_mod_cast rightOdd
  rw [Int.sub_emod, leftInt, rightInt]
  decide

theorem selected_logs_compatible
    (pairP pairQ : Nat × Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ)
    (exponentP exponentQ : Nat)
    (oddP : exponentP % 2 = 1) (oddQ : exponentQ % 2 = 1) :
    ((exponentQ : Int) - (exponentP : Int)) %
      (Nat.gcd (candidate baseP pairP - 1)
        (candidate baseQ pairQ - 1) : Int) = 0 := by
  rw [selected_predecessor_gcd_two pairP pairQ foundP foundQ]
  exact odd_difference_mod_two exponentP exponentQ oddP oddQ

end Cryptopals.OddCrtCompatibility61
