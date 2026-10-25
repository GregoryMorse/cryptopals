import WordMultiplyAccumulate

set_option autoImplicit false

/-! The n0'=1 Montgomery recurrence used by the historical prime. The
complete unwrapped result and single final selector are characterized for
all bounded raw products, not just canonical field operands. -/
namespace Cryptopals.WordMontgomeryReduction

def step (radix prime value : Nat) : Nat := (value + value % radix * prime) / radix

def run (radix prime : Nat) : Nat → Nat → Nat
  | 0, value => value
  | count + 1, value => run radix prime count (step radix prime value)

def correction (radix prime : Nat) : Nat → Nat → Nat
  | 0, _ => 0
  | count + 1, value => value % radix + radix * correction radix prime count (step radix prime value)

def select (bound prime value : Nat) : Nat :=
  if prime ≤ value then (value - prime) % bound else value % bound

theorem step_numerator (radix prime coefficient value : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) :
    radix * step radix prime value = value + value % radix * prime := by
  have split := Nat.mod_add_div value radix
  have exact : value + value % radix * prime = radix * (value / radix + value % radix * coefficient) := by
    calc
      _ = radix * (value / radix) + value % radix * (prime + 1) := by nlinarith
      _ = _ := by rw [special]; ring
  rw [step, exact, Nat.mul_div_cancel_left _ positive]

theorem step_fold (radix prime coefficient value : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) :
    step radix prime value = value / radix + value % radix * coefficient := by
  have numerator := step_numerator radix prime coefficient value positive special
  have split := Nat.mod_add_div value radix
  nlinarith [congrArg (fun x => value % radix * x) special]

theorem step_bounded (radix prime bound value : Nat) (positive : 0 < radix)
    (primeBound : prime < bound) (valueBound : value < bound) : step radix prime value < bound := by
  have remainder := Nat.mod_lt value positive
  have boundProduct := Nat.mul_le_mul (show value % radix ≤ radix - 1 by omega) (Nat.le_of_lt primeBound)
  apply (Nat.div_lt_iff_lt_mul positive).2
  have radixSplit : radix - 1 + 1 = radix := by omega
  nlinarith

theorem run_bounded (radix prime bound count value : Nat) (positive : 0 < radix)
    (primeBound : prime < bound) (valueBound : value < bound) : run radix prime count value < bound := by
  induction count generalizing value with
  | zero => exact valueBound
  | succ count ih => exact ih _ (step_bounded radix prime bound value positive primeBound valueBound)

theorem correction_bounded (radix prime count value : Nat) (positive : 0 < radix) :
    correction radix prime count value < radix ^ count := by
  induction count generalizing value with
  | zero => simp only [correction, pow_zero, Nat.lt_one_iff]
  | succ count ih =>
      have tail := ih (step radix prime value)
      have remainder := Nat.mod_lt value positive
      have scaled := Nat.mul_le_mul_left radix (show correction radix prime count (step radix prime value) + 1 ≤ radix ^ count by omega)
      simp only [correction, pow_succ]
      nlinarith

theorem run_identity (radix prime coefficient count value : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) :
    radix ^ count * run radix prime count value = value + prime * correction radix prime count value := by
  induction count generalizing value with
  | zero => simp only [run, correction, pow_zero, one_mul, mul_zero, Nat.add_zero]
  | succ count ih =>
      have tail := ih (step radix prime value)
      have numerator := step_numerator radix prime coefficient value positive special
      simp only [run, correction, pow_succ]
      nlinarith [congrArg (fun x => radix * x) tail]

theorem run_modEq (radix prime coefficient count value : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) :
    radix ^ count * run radix prime count value ≡ value [MOD prime] := by
  change (radix ^ count * run radix prime count value) % prime = value % prime
  rw [run_identity radix prime coefficient count value positive special, Nat.add_mul_mod_self_left]

theorem raw_run_bound (radix prime coefficient count value : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) (raw : value < (radix ^ count) * (radix ^ count)) :
    run radix prime count value < radix ^ count + prime := by
  have identity := run_identity radix prime coefficient count value positive special
  have digitBound := correction_bounded radix prime count value positive
  have multiple := Nat.mul_le_mul_left prime (Nat.le_of_lt digitBound)
  have boundPositive : 0 < radix ^ count := pow_pos positive _
  nlinarith

theorem canonical_run_bound (radix prime coefficient count value : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) (canonical : value < prime * radix ^ count) :
    run radix prime count value < 2 * prime := by
  have identity := run_identity radix prime coefficient count value positive special
  have digitBound := correction_bounded radix prime count value positive
  have multiple := Nat.mul_le_mul_left prime (Nat.le_of_lt digitBound)
  have boundPositive : 0 < radix ^ count := pow_pos positive _
  nlinarith

theorem selected_value (bound prime value : Nat) (primeBound : prime < bound) (valueBound : value < bound + prime) :
    select bound prime value = if prime ≤ value then value - prime else value := by
  unfold select
  split <;> apply Nat.mod_eq_of_lt <;> omega

theorem selected_bounded (bound prime value : Nat) (primeBound : prime < bound) (valueBound : value < bound + prime) :
    select bound prime value < bound := by
  rw [selected_value bound prime value primeBound valueBound]
  split <;> omega

theorem selected_canonical_iff (bound prime value : Nat) (primeBound : prime < bound) (valueBound : value < bound + prime) :
    select bound prime value < prime ↔ value < 2 * prime := by
  rw [selected_value bound prime value primeBound valueBound]
  split <;> omega

theorem selected_modEq (bound prime value : Nat) (primeBound : prime < bound) (valueBound : value < bound + prime) :
    select bound prime value ≡ value [MOD prime] := by
  rw [selected_value bound prime value primeBound valueBound]
  split
  next subtract =>
    change (value - prime) % prime = value % prime
    have form : value = value - prime + prime := by omega
    conv_rhs => rw [form, Nat.add_mod_right]
  next => exact Nat.ModEq.refl _

theorem reduced_product_bounded (radix prime coefficient count left right : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) (primeBound : prime < radix ^ count)
    (leftBound : left < radix ^ count) (rightBound : right < radix ^ count) :
    select (radix ^ count) prime (run radix prime count (left * right)) < radix ^ count := by
  have raw : left * right < (radix ^ count) * (radix ^ count) := by nlinarith
  exact selected_bounded _ _ _ primeBound (raw_run_bound radix prime coefficient count _ positive special raw)

theorem reduced_product_canonical (radix prime coefficient count left right : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) (primeBound : prime < radix ^ count)
    (leftBound : left < prime) (rightBound : right < prime) :
    select (radix ^ count) prime (run radix prime count (left * right)) < prime := by
  have raw : left * right < (radix ^ count) * (radix ^ count) := by nlinarith
  have canonical : left * right < prime * radix ^ count := by nlinarith
  exact (selected_canonical_iff _ _ _ primeBound (raw_run_bound radix prime coefficient count _ positive special raw)).2
    (canonical_run_bound radix prime coefficient count _ positive special canonical)

theorem reduced_product_modEq (radix prime coefficient count left right : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) (primeBound : prime < radix ^ count)
    (leftBound : left < radix ^ count) (rightBound : right < radix ^ count) :
    radix ^ count * select (radix ^ count) prime (run radix prime count (left * right)) ≡ left * right [MOD prime] := by
  have raw : left * right < (radix ^ count) * (radix ^ count) := by nlinarith
  have reduction := selected_modEq _ _ _ primeBound (raw_run_bound radix prime coefficient count _ positive special raw)
  have scaled := (Nat.ModEq.refl (radix ^ count)).mul reduction
  exact scaled.trans (run_modEq radix prime coefficient count _ positive special)

end Cryptopals.WordMontgomeryReduction
