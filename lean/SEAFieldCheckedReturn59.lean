import SEAUnitCheckedExpression59

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! A field execution succeeds exactly on the retained inverse guards.
Consequently every rejected denominator becomes an explicit empty return;
there is no unmodeled missing-success premise in a guarded branch. -/
namespace Cryptopals.SEAFieldCheckedReturn59

open SEAEtaRationalExpression59 SEAUnitCheckedExpression59

variable {R F : Type*} [CommRing R] [Field F]

theorem checked_value_of_good (f : R →+* F) (e : Expression R) (good : Good f e) :
    checkedValue f e=some (value f e) := by
  induction e with
  | atom a => rfl
  | add a b ha hb =>
    obtain ⟨aGood,bGood⟩ := (good_add f a b).mp good
    rw [checkedValue,ha aGood,hb bGood]
    rfl
  | mul a b ha hb =>
    obtain ⟨aGood,bGood⟩ := (good_mul f a b).mp good
    rw [checkedValue,ha aGood,hb bGood]
    rfl
  | neg a ha =>
    rw [checkedValue,ha ((good_neg f a).mp good)]
    rfl
  | inv a ha =>
    obtain ⟨aGood,nonzero⟩ := (inverse_guard_iff f a).mp good
    rw [checkedValue,ha aGood]
    apply (checked_inverse_iff_product _ _).mpr
    exact mul_inv_cancel₀ nonzero

theorem checked_value_some_iff (f : R →+* F) (e : Expression R) (result : F) :
    checkedValue f e=some result ↔ Good f e ∧ result=value f e := by
  constructor
  · intro returned
    simpa only [RingHom.id_comp,RingHom.id_apply] using checked_value_field f (RingHom.id F) e result returned
  · rintro ⟨good,rfl⟩
    exact checked_value_of_good f e good

theorem checked_value_none_iff (f : R →+* F) (e : Expression R) :
    checkedValue f e=none ↔ ¬Good f e := by
  constructor
  · intro rejected good
    rw [checked_value_of_good f e good] at rejected
    contradiction
  · intro bad
    cases returned : checkedValue f e with
    | none => rfl
    | some result => exact False.elim (bad ((checked_value_some_iff f e result).mp returned).1)

end Cryptopals.SEAFieldCheckedReturn59
