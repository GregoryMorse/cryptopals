import LimbSourceLayout
import WordMontgomeryReduction
import WordStateIteration

set_option autoImplicit false
set_option Elab.async false

/-! One literal low-word fold of the historical multiplier. The source
uses a left/right 32-bit split, a full product with 0xffffffff00000001,
three ADCs and a final ADC of zero into the product's high word. -/
namespace Cryptopals.P256MontgomeryFold

open P256CarryLimb

def half : Nat := 2 ^ 32
def constant : Nat := radix - half + 1
def prime : Nat := P256CarryFault.prime
def coefficient : Nat := half + radix ^ 2 * constant

theorem parameter_identity : prime + 1 = radix * coefficient := by
  norm_num [prime, P256CarryFault.prime, coefficient, constant, half, radix]
theorem half_square : half * half = radix := by norm_num [half, radix]
theorem parameter_bounds : 0 < half ∧ half < radix ∧ constant < radix ∧ prime < radix ^ 4 := by
  norm_num [prime, P256CarryFault.prime, constant, half, radix]

def lower (words : Words) : Words := ⟨words.w1, words.w2, words.w3, 0⟩

def correction (digit : Nat) : Words :=
  ⟨(digit * half) % radix, (digit * half) / radix,
    (digit * constant) % radix, (digit * constant) / radix⟩

def fold (words : Words) : Words × Nat := addChain (lower words) (correction words.w0)

theorem split_shift (digit : Nat) : (digit * half) / radix = digit / half := by
  rw [← half_square, Nat.mul_div_mul_right _ _ (by decide : 0 < half)]

theorem lower_bound (words : Words) (within : bounded words) : bounded (lower words) :=
  ⟨within.2.1, within.2.2.1, within.2.2.2, by change 0 < radix; decide⟩

theorem correction_bound (digit : Nat) (within : digit < radix) : bounded (correction digit) := by
  have h := WordMultiplyAccumulate.product_bounds radix digit half (by decide) within parameter_bounds.2.1
  have c := WordMultiplyAccumulate.product_bounds radix digit constant (by decide) within parameter_bounds.2.2.1
  exact ⟨h.1, h.2, c.1, c.2⟩

theorem correction_pack (digit : Nat) : pack (correction digit) = digit * coefficient := by
  have h := Nat.mod_add_div (digit * half) radix
  have c := Nat.mod_add_div (digit * constant) radix
  unfold correction pack coefficient
  linear_combination h + radix ^ 2 * c

theorem input_split (words : Words) : pack words = words.w0 + radix * pack (lower words) := by
  unfold pack lower
  ring

theorem input_low (words : Words) (within : bounded words) : pack words % radix = words.w0 := by
  rw [input_split, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt within.1]

theorem input_high (words : Words) (within : bounded words) : pack words / radix = pack (lower words) := by
  rw [input_split, Nat.add_mul_div_left _ _ (by decide : 0 < radix), Nat.div_eq_of_lt within.1, Nat.zero_add]

theorem fold_equation (words : Words) (within : bounded words) :
    pack (fold words).1 + radix ^ 4 * (fold words).2 =
      WordMontgomeryReduction.step radix prime (pack words) := by
  have addition := addChain_correct (lower words) (correction words.w0)
    (lower_bound words within) (correction_bound words.w0 within.1)
  rw [WordMontgomeryReduction.step_fold radix prime coefficient (pack words) (by decide) parameter_identity,
    input_low words within, input_high words within]
  simpa only [fold, correction_pack] using addition.1

theorem carry_zero (bound low carry value : Nat) (_positive : 0 < bound)
    (below : value < bound) (equation : low + bound * carry = value) : carry = 0 ∧ low = value := by
  have zero : carry = 0 := by nlinarith only [below, equation]
  exact ⟨zero, by simpa only [zero, mul_zero, Nat.add_zero] using equation⟩

theorem fold_contract (words : Words) (within : bounded words) :
    bounded (fold words).1 ∧ (fold words).2 = 0 ∧
      pack (fold words).1 = WordMontgomeryReduction.step radix prime (pack words) := by
  have addition := addChain_correct (lower words) (correction words.w0)
    (lower_bound words within) (correction_bound words.w0 within.1)
  have equation := fold_equation words within
  have reduced := WordMontgomeryReduction.step_bounded radix prime (radix ^ 4) (pack words)
    (by decide) parameter_bounds.2.2.2 (pack_lt_radix_four words within)
  have contract := carry_zero (radix ^ 4) (pack (fold words).1) (fold words).2
    (WordMontgomeryReduction.step radix prime (pack words)) (pow_pos (by decide) 4) reduced equation
  exact ⟨addition.2.1, contract⟩

def loop : Nat → Words → Words := WordStateIteration.iterate (fun words => (fold words).1)

theorem loop_contract (count : Nat) (words : Words) (within : bounded words) :
    bounded (loop count words) ∧
      pack (loop count words) = WordMontgomeryReduction.run radix prime count (pack words) :=
  WordStateIteration.montgomery_contract (fun state => (fold state).1) pack bounded radix prime
    (fun state condition => ⟨(fold_contract state condition).1, (fold_contract state condition).2.2⟩)
    count words within

theorem four_folds (words : Words) (within : bounded words) :
    bounded (loop 4 words) ∧ pack (loop 4 words) = WordMontgomeryReduction.run radix prime 4 (pack words) :=
  loop_contract 4 words within

end Cryptopals.P256MontgomeryFold
