import WordMontgomeryReduction

set_option autoImplicit false

/-! Reducing only the low half and then adding the original high half
is exactly full-width Montgomery reduction. This is the rearrangement
used by the internal historical multiplication and square schedules. -/
namespace Cryptopals.WordMontgomeryHigh

theorem step_add_high (radix prime coefficient value high : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) :
    WordMontgomeryReduction.step radix prime (value + radix * high) =
      WordMontgomeryReduction.step radix prime value + high := by
  rw [WordMontgomeryReduction.step_fold radix prime coefficient _ positive special,
    WordMontgomeryReduction.step_fold radix prime coefficient _ positive special,
    Nat.add_mul_div_left _ _ positive, Nat.add_mul_mod_self_left]
  omega

theorem run_add_high (radix prime coefficient count value high : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) :
    WordMontgomeryReduction.run radix prime count (value + radix ^ count * high) =
      WordMontgomeryReduction.run radix prime count value + high := by
  induction count generalizing value with
  | zero => simp only [WordMontgomeryReduction.run, pow_zero, one_mul]
  | succ count ih =>
      have split : value + radix ^ (count + 1) * high = value + radix * (radix ^ count * high) := by ring
      rw [WordMontgomeryReduction.run, split, step_add_high radix prime coefficient _ _ positive special, ih]
      rfl

theorem full_split (radix prime coefficient count value : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) :
    WordMontgomeryReduction.run radix prime count value =
      WordMontgomeryReduction.run radix prime count (value % radix ^ count) + value / radix ^ count := by
  have split := Nat.mod_add_div value (radix ^ count)
  conv_lhs => rw [← split]
  exact run_add_high radix prime coefficient count _ _ positive special

theorem low_half_bounded (radix prime count value : Nat) (positive : 0 < radix) (primeBound : prime < radix ^ count) :
    WordMontgomeryReduction.run radix prime count (value % radix ^ count) < radix ^ count :=
  WordMontgomeryReduction.run_bounded radix prime (radix ^ count) count _ positive primeBound
    (Nat.mod_lt _ (pow_pos positive _))

theorem high_add_bound (radix prime coefficient count value : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) (raw : value < radix ^ count * radix ^ count) :
    WordMontgomeryReduction.run radix prime count (value % radix ^ count) + value / radix ^ count < radix ^ count + prime := by
  rw [← full_split radix prime coefficient count value positive special]
  exact WordMontgomeryReduction.raw_run_bound radix prime coefficient count value positive special raw

end Cryptopals.WordMontgomeryHigh
