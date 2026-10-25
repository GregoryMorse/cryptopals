import ManualModularPower
import Mathlib.NumberTheory.LegendreSymbol.QuadraticChar.Basic

set_option autoImplicit false

/-! The source integer quadratic-character decoder, driven by the actual
manual accumulator power. Euler's criterion is reused; this bridge proves
all source return branches, the defensive guard and signed normalization. -/
namespace Cryptopals.IntegerQuadraticCharacter

def residue (p : Nat) (value : Int) : Nat := ManualModularPower.power p value ((p - 1) / 2)

def decode (p value : Nat) : Int := if value = p - 1 then -1 else (value : Int)

def reference (p : Nat) (value : Int) : Int := decode p (residue p value)

def checked (p : Nat) (value : Int) : Except Unit Int :=
  if p < 3 ∨ p % 2 = 0 then .error () else
    let symbol := residue p value
    if symbol = p - 1 then .ok (-1) else
      if symbol = 0 ∨ symbol = 1 then .ok (symbol : Int) else .error ()

def hasRoot (p : Nat) (value : Int) : Bool := decide (0 ≤ reference p value)

variable (p : Nat) [Fact (Nat.Prime p)]

theorem residue_value (value : Int) : residue p value = ((value : ZMod p) ^ ((p - 1) / 2)).val :=
  ManualModularPower.power_value p value ((p - 1) / 2)

theorem residue_bounded (value : Int) : residue p value < p :=
  ManualModularPower.power_canonical p value ((p - 1) / 2)

theorem prime_odd (large : 2 < p) : p % 2 = 1 := by
  obtain ⟨index, form⟩ := (Fact.out : Nat.Prime p).odd_of_ne_two (by omega)
  omega

theorem euler_field (large : 2 < p) (value : Int) :
    (quadraticChar (ZMod p) (value : ZMod p) : ZMod p) =
      (value : ZMod p) ^ ((p - 1) / 2) := by
  have odd := prime_odd p large
  have character := quadraticChar_eq_pow_of_char_ne_two'
    (F := ZMod p) (by rw [ZMod.ringChar_zmod_n]; omega) (value : ZMod p)
  simpa only [ZMod.card, show p / 2 = (p - 1) / 2 by omega] using character

theorem residue_zero (large : 2 < p) (value : Int) (zero : (value : ZMod p) = 0) : residue p value = 0 := by
  rw [residue_value, zero, zero_pow (by omega : (p - 1) / 2 ≠ 0), ZMod.val_zero]

theorem residue_of_character_one (large : 2 < p) (value : Int)
    (character : quadraticChar (ZMod p) (value : ZMod p) = 1) : residue p value = 1 := by
  have law := euler_field p large value
  rw [character, Int.cast_one] at law
  rw [residue_value, ← law, ZMod.val_one]

theorem residue_of_character_negative (large : 2 < p) (value : Int)
    (character : quadraticChar (ZMod p) (value : ZMod p) = -1) : residue p value = p - 1 := by
  have law := euler_field p large value
  rw [character, Int.cast_neg, Int.cast_one] at law
  rw [residue_value, ← law, ZMod.neg_val, ZMod.val_one]
  simp only [one_ne_zero, ↓reduceIte]

theorem residue_cases (large : 2 < p) (value : Int) :
    residue p value = 0 ∨ residue p value = 1 ∨ residue p value = p - 1 := by
  by_cases zero : (value : ZMod p) = 0
  · exact Or.inl (residue_zero p large value zero)
  · obtain positive | negative := quadraticChar_dichotomy zero
    · exact Or.inr (Or.inl (residue_of_character_one p large value positive))
    · exact Or.inr (Or.inr (residue_of_character_negative p large value negative))

theorem reference_exact (large : 2 < p) (value : Int) :
    reference p value = quadraticChar (ZMod p) (value : ZMod p) := by
  by_cases zero : (value : ZMod p) = 0
  · have character := quadraticChar_eq_zero_iff.mpr zero
    rw [reference, residue_zero p large value zero, character]
    simp [decode, show (0 : Nat) ≠ p - 1 by omega]
  · obtain positive | negative := quadraticChar_dichotomy zero
    · rw [reference, residue_of_character_one p large value positive, positive]
      simp [decode, show 1 ≠ p - 1 by omega]
    · rw [reference, residue_of_character_negative p large value negative, negative]
      simp [decode]

theorem checked_reference (large : 2 < p) (value : Int) : checked p value = .ok (reference p value) := by
  have odd := prime_odd p large
  have guard : ¬ (p < 3 ∨ p % 2 = 0) := by omega
  rw [checked, ite_eq_right guard]
  by_cases negative : residue p value = p - 1
  · simp only [negative, ↓reduceIte, reference, decode]
  · obtain zero | one | minus := residue_cases p large value
    · simp only [zero, show (0 : Nat) ≠ p - 1 by omega, reference, decode, ↓reduceIte, true_or]
    · simp only [one, show (1 : Nat) ≠ p - 1 by omega, reference, decode, ↓reduceIte, or_true]
    · contradiction

theorem checked_exact (large : 2 < p) (value : Int) :
    checked p value = .ok (quadraticChar (ZMod p) (value : ZMod p)) := by
  rw [checked_reference p large value, reference_exact p large value]

theorem reference_zero_iff (large : 2 < p) (value : Int) : reference p value = 0 ↔ value % (p : Int) = 0 := by
  rw [reference_exact p large value, quadraticChar_eq_zero_iff]
  rw [ZMod.intCast_zmod_eq_zero_iff_dvd, Int.dvd_iff_emod_eq_zero]

theorem reference_negative_iff (large : 2 < p) (value : Int) :
    reference p value = -1 ↔ ¬ IsSquare (value : ZMod p) := by
  rw [reference_exact p large value, quadraticChar_neg_one_iff_not_isSquare]

theorem has_root_iff (large : 2 < p) (value : Int) :
    hasRoot p value = true ↔ ∃ root : ZMod p, root ^ 2 = (value : ZMod p) := by
  rw [hasRoot, decide_eq_true_eq, reference_exact p large value]
  by_cases zero : (value : ZMod p) = 0
  · simp [zero]
  · obtain positive | negative := quadraticChar_dichotomy zero
    · rw [positive]
      have square := (quadraticChar_one_iff_isSquare zero).1 positive
      obtain ⟨root, hroot⟩ := square
      exact ⟨fun _ => ⟨root, by simpa only [pow_two] using hroot.symm⟩, fun _ => by decide⟩
    · rw [negative]
      have nonsquare := (quadraticChar_neg_one_iff_not_isSquare).1 negative
      constructor
      · intro impossible; omega
      · rintro ⟨root, equation⟩
        exact False.elim (nonsquare ⟨root, by simpa only [pow_two] using equation.symm⟩)

theorem reference_periodic (large : 2 < p) (value : Int) : reference p (value % (p : Int)) = reference p value := by
  rw [reference_exact p large _, reference_exact p large _, ZMod.intCast_mod]

end Cryptopals.IntegerQuadraticCharacter
