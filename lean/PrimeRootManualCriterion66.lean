import PrimeRootModFour66
import ModularArithmetic
import Mathlib.NumberTheory.LegendreSymbol.Basic

set_option autoImplicit false

namespace Cryptopals.PrimeRootManualCriterion66

open Cryptopals.ModularArithmetic Cryptopals.PrimeRootModFour66
open Cryptopals.FaultOracle

theorem pow_mod_cast (p : Nat) [Fact p.Prime] (value : ZMod p)
    (exponent : Nat) :
    ((powMod value.val exponent p : Nat) : ZMod p) = value ^ exponent := by
  rw [powMod_eq, ZMod.natCast_mod, Nat.cast_pow, ZMod.natCast_zmod_val]

theorem pow_mod_one_iff (p : Nat) [Fact p.Prime]
    (modFour : p % 4 = 3) (value : ZMod p) (exponent : Nat) :
    powMod value.val exponent p = 1 ↔ value ^ exponent = 1 := by
  have positive : 0 < p := by omega
  have oneBelow : 1 < p := by omega
  have bound := powMod_bound value.val exponent p positive
  have cast := pow_mod_cast p value exponent
  constructor
  · intro equal
    rw [equal] at cast
    simpa using cast.symm
  · intro equal
    have castOne : ((powMod value.val exponent p : Nat) : ZMod p) = 1 := by
      rw [cast, equal]
    have values := congrArg ZMod.val castOne
    have oneMod : 1 % p = 1 := Nat.mod_eq_of_lt oneBelow
    simpa only [ZMod.val_natCast_of_lt bound, ZMod.val_one_eq_one_mod,
      oneMod] using values

/-- The integer output of the handwritten Legendre power has exactly the
    three residues handled by the host helper on this prime-field branch. -/
theorem manual_legendre_values (p : Nat) [Fact p.Prime]
    (modFour : p % 4 = 3) (value : ZMod p) :
    powMod value.val ((p - 1) / 2) p = 0 ∨
      powMod value.val ((p - 1) / 2) p = 1 ∨
      powMod value.val ((p - 1) / 2) p = p - 1 := by
  have positive : 0 < p := by omega
  have half : p / 2 = (p - 1) / 2 := by omega
  let symbol := powMod value.val ((p - 1) / 2) p
  have bound : symbol < p := powMod_bound value.val ((p - 1) / 2) p positive
  have cast : (symbol : ZMod p) = value ^ ((p - 1) / 2) :=
    pow_mod_cast p value ((p - 1) / 2)
  have symbolVal : (symbol : ZMod p).val = symbol :=
    ZMod.val_natCast_of_lt bound
  by_cases zero : value = 0
  · have exponentPositive : 0 < (p - 1) / 2 := by omega
    have castZero : (symbol : ZMod p) = 0 := by
      rw [cast, zero]
      exact zero_pow (Nat.ne_of_gt exponentPositive)
    left
    have values := congrArg ZMod.val castZero
    simpa only [symbolVal, ZMod.val_zero] using values
  · have choices := ZMod.pow_div_two_eq_neg_one_or_one p zero
    rw [half] at choices
    rcases choices with one | negOne
    · exact Or.inr (Or.inl ((pow_mod_one_iff p modFour value _).mpr one))
    · have negVal : (-1 : ZMod p).val = p - 1 := by
        cases p with
        | zero => omega
        | succ n => simp
      have castNeg : (symbol : ZMod p) = -1 := cast.trans negOne
      right
      right
      have values := congrArg ZMod.val castNeg
      simpa only [symbolVal, negVal] using values

/-- On the p = 3 (mod 4) branch, the exact handwritten-power Legendre test
    accepts zero or a square, and rejects every nonsquare. -/
theorem manual_legendre_square_iff (p : Nat) [Fact p.Prime]
    (modFour : p % 4 = 3) (value : ZMod p) :
    (value = 0 ∨ powMod value.val ((p - 1) / 2) p = 1) ↔
      ∃ root : ZMod p, root * root = value := by
  by_cases zero : value = 0
  · constructor
    · intro _
      exact ⟨0, by simp [zero]⟩
    · intro _
      exact Or.inl zero
  · have half : p / 2 = (p - 1) / 2 := by omega
    have euler := ZMod.euler_criterion p zero
    rw [half] at euler
    have power := pow_mod_one_iff p modFour value ((p - 1) / 2)
    constructor
    · intro accepted
      rcases accepted with impossible | one
      · exact False.elim (zero impossible)
      · obtain ⟨root, square⟩ := euler.mpr (power.mp one)
        exact ⟨root, square.symm⟩
    · rintro ⟨root, square⟩
      exact Or.inr (power.mpr (euler.mp ⟨root, square.symm⟩))

/-- Field-level model of the handwritten modular powers and Legendre gate. -/
def canonicalRoot3Manual (p : Nat) [Fact p.Prime] (value : ZMod p) :
    Option (ZMod p) :=
  let root : ZMod p := powMod value.val ((p + 1) / 4) p
  if value = 0 ∨ powMod value.val ((p - 1) / 2) p = 1 then
    some (if root.val ≤ (-root).val then root else -root)
  else none

theorem canonical_root3_manual_eq_spec (p : Nat) [Fact p.Prime]
    (modFour : p % 4 = 3) (value : ZMod p) :
    canonicalRoot3Manual p value = canonicalSquareRoot p value := by
  let exponent := (p + 1) / 4
  let root : ZMod p := powMod value.val exponent p
  have rootCast : root = value ^ exponent := pow_mod_cast p value exponent
  let accepted : Prop := value = 0 ∨ powMod value.val ((p - 1) / 2) p = 1
  have exact := manual_legendre_square_iff p modFour value
  have shortcut := canonical_root3_eq_spec p modFour value
  by_cases yes : accepted
  · obtain ⟨source, sourceSquare⟩ := exact.mp yes
    have square := candidate_square_of_square p modFour value source sourceSquare
    change (if accepted then
        some (if root.val ≤ (-root).val then root else -root)
        else none) = canonicalSquareRoot p value
    rw [ite_eq_left yes, rootCast]
    simpa only [canonicalRoot3, ite_eq_left square] using shortcut
  · have nonsquare : ¬∃ source : ZMod p, source * source = value := by
      intro witness
      exact yes (exact.mpr witness)
    have bad : ¬value ^ exponent * value ^ exponent = value := by
      intro square
      exact nonsquare ⟨value ^ exponent, square⟩
    change (if accepted then
        some (if root.val ≤ (-root).val then root else -root)
        else none) = canonicalSquareRoot p value
    rw [ite_eq_right yes]
    have absent : canonicalSquareRoot p value = none := by
      cases found : canonicalSquareRoot p value with
      | none => rfl
      | some returned =>
          exact False.elim (nonsquare ⟨returned,
            canonical_square_root_sound p value returned found⟩)
    exact absent.symm

end Cryptopals.PrimeRootManualCriterion66
