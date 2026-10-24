import DdfCachedArithmetic63
import Mathlib.RingTheory.AdjoinRoot

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Manual binary polynomial modular powering. Schoolbook multiplication
and manual Euclidean remainder implement every operation; a quotient ring
is used only as the mathematical interpretation in the proof. The count
includes the final unconditional squaring present in both source loops. -/
namespace Cryptopals.PolynomialWordPower63

open Polynomial GF128WordPolynomial GF128WordDivision PolynomialWordCanonical
open DdfCachedArithmetic63

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

noncomputable def residue (modulus value : List Word) : AdjoinRoot (denote modulus) :=
  AdjoinRoot.mk (denote modulus) (denote value)

@[irreducible] def multiplyMod (modulus : List Word) (nonempty : trimWords modulus ≠ []) (left right : List Word) : List Word :=
  remainder modulus (schoolbookMultiply left right) nonempty

theorem remainder_residue (modulus value : List Word) (nonempty : trimWords modulus ≠ []) :
    residue modulus (remainder modulus value nonempty) = residue modulus value := by
  have vanished := (AdjoinRoot.mk_eq_zero (f := denote modulus)).mpr
    (remainder_congruent modulus value nonempty)
  rw [map_sub] at vanished
  exact sub_eq_zero.mp vanished

theorem multiplyMod_residue (modulus : List Word) (nonempty : trimWords modulus ≠ []) (left right : List Word) :
    residue modulus (multiplyMod modulus nonempty left right) = residue modulus left * residue modulus right := by
  rw [multiplyMod, remainder_residue]
  exact congrArg (AdjoinRoot.mk (denote modulus)) (denote_schoolbookMultiply left right) |>.trans (map_mul _ _ _)

theorem multiplyMod_canonical (modulus : List Word) (nonempty : trimWords modulus ≠ []) (left right : List Word) :
    trimWords (multiplyMod modulus nonempty left right) = multiplyMod modulus nonempty left right := by
  rw [multiplyMod]
  exact (divideWords_canonical (schoolbookMultiply left right) modulus nonempty).2

def powerLoop (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (exponent : Nat) (base result : List Word) : List Word :=
  if zero : exponent = 0 then result
  else powerLoop modulus nonempty (exponent / 2)
    (multiplyMod modulus nonempty base base)
    (if exponent % 2 = 1 then multiplyMod modulus nonempty result base else result)
  termination_by exponent
  decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

theorem powerLoop_zero (modulus : List Word) (nonempty : trimWords modulus ≠ []) (base result : List Word) :
    powerLoop modulus nonempty 0 base result = result := by
  rw [powerLoop]
  simp

theorem powerLoop_step (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (exponent : Nat) (base result : List Word) (zero : exponent ≠ 0) :
    powerLoop modulus nonempty exponent base result = powerLoop modulus nonempty (exponent / 2)
      (multiplyMod modulus nonempty base base)
      (if exponent % 2 = 1 then multiplyMod modulus nonempty result base else result) := by
  rw [powerLoop]
  simp only [zero, dite_false]

theorem powerLoop_residue (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (exponent : Nat) (base result : List Word) :
    residue modulus (powerLoop modulus nonempty exponent base result) =
      residue modulus result * residue modulus base ^ exponent := by
  induction exponent using Nat.strong_induction_on generalizing base result with
  | h exponent ih =>
    by_cases zero : exponent = 0
    · subst exponent
      rw [powerLoop_zero, pow_zero, mul_one]
    · have smaller := Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide : 1 < 2)
      rw [powerLoop_step modulus nonempty exponent base result zero]
      by_cases odd : exponent % 2 = 1
      · simp only [odd, ite_true]
        rw [ih (exponent / 2) smaller, multiplyMod_residue, multiplyMod_residue]
        have exponentOdd : exponent = 2 * (exponent / 2) + 1 := by omega
        have powered : residue modulus base ^ exponent =
            (residue modulus base * residue modulus base) ^ (exponent / 2) * residue modulus base := by
          calc
            _ = residue modulus base ^ (2 * (exponent / 2) + 1) := congrArg _ exponentOdd
            _ = _ := by simp only [pow_add, pow_one, pow_mul, pow_two]
        rw [powered]
        ring
      · simp only [odd, ite_false]
        rw [ih (exponent / 2) smaller, multiplyMod_residue]
        have exponentEven : exponent = 2 * (exponent / 2) := by omega
        have powered : residue modulus base ^ exponent =
            (residue modulus base * residue modulus base) ^ (exponent / 2) := by
          calc
            _ = residue modulus base ^ (2 * (exponent / 2)) := congrArg _ exponentEven
            _ = _ := by simp only [pow_mul, pow_two]
        rw [powered]

theorem powerLoop_canonical (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (exponent : Nat) (base result : List Word) (canonical : trimWords result = result) :
    trimWords (powerLoop modulus nonempty exponent base result) = powerLoop modulus nonempty exponent base result := by
  induction exponent using Nat.strong_induction_on generalizing base result with
  | h exponent ih =>
    by_cases zero : exponent = 0
    · subst exponent
      simpa only [powerLoop_zero] using canonical
    · have smaller := Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide : 1 < 2)
      simp only [powerLoop_step modulus nonempty exponent base result zero]
      apply ih (exponent / 2) smaller
      split
      · exact multiplyMod_canonical _ _ _ _
      · exact canonical

@[irreducible] def powerWords (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (base : List Word) (exponent : Nat) : List Word :=
  powerLoop modulus nonempty exponent (remainder modulus base nonempty) (remainder modulus [1] nonempty)

theorem powerWords_residue (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (base : List Word) (exponent : Nat) :
    residue modulus (powerWords modulus nonempty base exponent) = residue modulus base ^ exponent := by
  rw [powerWords, powerLoop_residue, remainder_residue, remainder_residue]
  have one : residue modulus [1] = 1 := by
    dsimp only [residue]
    rw [denote_one, map_one]
  rw [one, one_mul]

theorem powerWords_congruent (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (base : List Word) (exponent : Nat) :
    denote modulus ∣ denote (powerWords modulus nonempty base exponent) - denote base ^ exponent := by
  apply (AdjoinRoot.mk_eq_zero (f := denote modulus)).mp
  rw [map_sub, map_pow]
  exact sub_eq_zero.mpr (powerWords_residue modulus nonempty base exponent)

theorem powerWords_canonical (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (base : List Word) (exponent : Nat) :
    trimWords (powerWords modulus nonempty base exponent) = powerWords modulus nonempty base exponent := by
  rw [powerWords]
  exact powerLoop_canonical modulus nonempty exponent _ _ (divideWords_canonical [1] modulus nonempty).2

theorem powerWords_at_root {E : Type*} [CommRing E] [Algebra Field E]
    (modulus base : List Word) (nonempty : trimWords modulus ≠ []) (exponent : Nat)
    (root : E) (rootOf : aeval root (denote modulus) = 0) :
    aeval root (denote (powerWords modulus nonempty base exponent)) = (aeval root (denote base)) ^ exponent := by
  obtain ⟨quotient, exactDivision⟩ := powerWords_congruent modulus nonempty base exponent
  have evaluated := congrArg (aeval root) exactDivision
  simp only [map_sub, map_pow, map_mul, rootOf, zero_mul] at evaluated
  exact sub_eq_zero.mp evaluated

def iterations (exponent : Nat) : Nat :=
  if zero : exponent = 0 then 0 else iterations (exponent / 2) + 1
  termination_by exponent
  decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

def multiplications (exponent : Nat) : Nat :=
  if zero : exponent = 0 then 0 else multiplications (exponent / 2) + 1 + (if exponent % 2 = 1 then 1 else 0)
  termination_by exponent
  decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

theorem iterations_zero : iterations 0 = 0 := by
  rw [iterations]
  simp

theorem multiplications_zero : multiplications 0 = 0 := by
  rw [multiplications]
  simp

theorem iterations_le_bits (bits exponent : Nat) (bound : exponent < 2 ^ bits) : iterations exponent ≤ bits := by
  induction bits generalizing exponent with
  | zero =>
    have zero : exponent = 0 := by simpa only [pow_zero, Nat.lt_one_iff] using bound
    subst exponent
    exact iterations_zero.le
  | succ bits ih =>
    by_cases zero : exponent = 0
    · subst exponent
      rw [iterations_zero]
      exact Nat.zero_le _
    · have halfBound : exponent / 2 < 2 ^ bits := by
        apply (Nat.div_lt_iff_lt_mul (by decide : 0 < 2)).mpr
        simpa only [pow_succ] using bound
      rw [iterations]
      simp only [zero, dite_false]
      have half := ih (exponent / 2) halfBound
      omega

theorem multiplications_le_twice_iterations (exponent : Nat) : multiplications exponent ≤ 2 * iterations exponent := by
  induction exponent using Nat.strong_induction_on with
  | h exponent ih =>
    by_cases zero : exponent = 0
    · subst exponent
      rw [multiplications_zero, iterations_zero, mul_zero]
    · have smaller := Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide : 1 < 2)
      have half := ih (exponent / 2) smaller
      rw [multiplications, iterations]
      simp only [zero, dite_false]
      split <;> omega

theorem multiplications_le_bits (bits exponent : Nat) (bound : exponent < 2 ^ bits) : multiplications exponent ≤ 2 * bits :=
  le_trans (multiplications_le_twice_iterations exponent) (Nat.mul_le_mul_left 2 (iterations_le_bits bits exponent bound))

end Cryptopals.PolynomialWordPower63
