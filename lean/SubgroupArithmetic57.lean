import Mathlib.Data.ZMod.Basic
import Mathlib.Tactic.LinearCombination

set_option autoImplicit false

/-! The handwritten Euclidean loops used by the generalized host CRT.
No library gcd or inverse is called by these program definitions. -/
namespace Cryptopals.SubgroupArithmetic57

def gcdLoop (left right : Nat) : Nat :=
  if _zero : right = 0 then left else gcdLoop right (left % right)
termination_by right
decreasing_by exact Nat.mod_lt _ (Nat.pos_of_ne_zero _zero)

theorem gcd_loop_correct (left right : Nat) : gcdLoop left right = Nat.gcd left right := by
  fun_induction gcdLoop left right with
  | case1 => simp
  | case2 left right nonzero ih =>
      rw [Nat.gcd_comm left right, Nat.gcd_rec, Nat.gcd_comm (left % right) right]
      exact ih

def inverseLoop (oldR r : Nat) (oldS s : Int) : Nat × Int :=
  if _zero : r = 0 then (oldR, oldS)
  else
    let quotient := oldR / r
    inverseLoop r (oldR % r) s (oldS - (quotient : Int) * s)
termination_by r
decreasing_by exact Nat.mod_lt _ (Nat.pos_of_ne_zero _zero)

theorem inverse_loop_gcd (oldR r : Nat) (oldS s : Int) :
    (inverseLoop oldR r oldS s).1 = Nat.gcd oldR r := by
  fun_induction inverseLoop oldR r oldS s with
  | case1 => simp
  | case2 oldR r oldS s nonzero quotient ih =>
      rw [Nat.gcd_comm oldR r, Nat.gcd_rec, Nat.gcd_comm (oldR % r) r]
      exact ih

theorem inverse_loop_invariant (p : Nat) (value : ZMod p)
    (oldR r : Nat) (oldS s : Int)
    (oldLaw : (oldS : ZMod p) * value = (oldR : ZMod p))
    (newLaw : (s : ZMod p) * value = (r : ZMod p)) :
    let result := inverseLoop oldR r oldS s
    (result.2 : ZMod p) * value = (result.1 : ZMod p) := by
  fun_induction inverseLoop oldR r oldS s with
  | case1 => exact oldLaw
  | case2 oldR r oldS s nonzero quotient ih =>
      apply ih newLaw
      have division := congrArg (fun n : Nat => (n : ZMod p)) (Nat.mod_add_div oldR r)
      simp only [Nat.cast_add, Nat.cast_mul] at division
      push_cast
      rw [sub_mul, oldLaw, mul_assoc, newLaw]
      linear_combination -division

def inverse (value modulus : Nat) : Option Int :=
  if 1 < modulus then
    let result := inverseLoop (value % modulus) modulus 1 0
    if result.1 = 1 then some (result.2 % (modulus : Int)) else none
  else none

theorem inverse_correct (value modulus : Nat) (positive : 1 < modulus)
    (coprime : value.Coprime modulus) :
    ∃ result, inverse value modulus = some result ∧
      (value : ZMod modulus) * (result : ZMod modulus) = 1 := by
  let output := inverseLoop (value % modulus) modulus 1 0
  have gcdOne : output.1 = 1 := by
    rw [inverse_loop_gcd, ← Nat.gcd_rec modulus value, Nat.gcd_comm]
    exact coprime
  have invariant := inverse_loop_invariant modulus (value : ZMod modulus)
    (value % modulus) modulus 1 0 (by simp) (by simp)
  have law : (output.2 : ZMod modulus) * (value : ZMod modulus) = 1 := by
    simpa only [output, gcdOne, Nat.cast_one] using invariant
  refine ⟨output.2 % (modulus : Int), ?_, ?_⟩
  · simp only [inverse, positive, ite_true, output, gcdOne]
  · rw [ZMod.intCast_mod, mul_comm]
    exact law

theorem inverse_rejects_non_coprime (value modulus : Nat)
    (notCoprime : ¬value.Coprime modulus) : inverse value modulus = none := by
  have gcdNotOne : (inverseLoop (value % modulus) modulus 1 0).1 ≠ 1 := by
    rw [inverse_loop_gcd, ← Nat.gcd_rec modulus value, Nat.gcd_comm]
    exact notCoprime
  simp [inverse, gcdNotOne]

end Cryptopals.SubgroupArithmetic57
