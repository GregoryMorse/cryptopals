import RSAUnitPowerReadout61
import RSA61PowerBitWork

set_option autoImplicit false
set_option Elab.async false

/-! Concrete bridge between the unit-group powers used by the local-log
proof and the manual natural-number modular-power routine. -/
namespace Cryptopals.RSA61UnitPowerVal

open ModularArithmetic

variable (n : Nat) [NeZero n]

theorem unit_pow_val (base : (ZMod n)ˣ) (exponent : Nat) :
    ((base ^ exponent : (ZMod n)ˣ) : ZMod n).val =
      powMod (base : ZMod n).val exponent n := by
  calc
    ((base ^ exponent : (ZMod n)ˣ) : ZMod n).val =
        ((base : ZMod n) ^ exponent).val :=
      congrArg ZMod.val (Units.val_pow_eq_pow_val base exponent)
    _ = ((((base : ZMod n).val ^ exponent : Nat) : ZMod n)).val := by
      simp only [Nat.cast_pow, ZMod.natCast_zmod_val]
    _ = powMod (base : ZMod n).val exponent n := by
      rw [ZMod.val_natCast, powMod_eq]

theorem projected_power_eq_iff
    (base target : (ZMod n)ˣ) (projection index : Nat) :
    powMod (powMod (base : ZMod n).val projection n) index n =
      powMod (target : ZMod n).val projection n ↔
      (base ^ projection) ^ index = target ^ projection := by
  rw [← unit_pow_val n base projection,
    ← unit_pow_val n (base ^ projection) index,
    ← unit_pow_val n target projection]
  constructor
  · intro same
    apply Units.ext
    apply ZMod.val_injective
    exact same
  · intro same
    exact congrArg (fun unit : (ZMod n)ˣ => (unit : ZMod n).val) same

end Cryptopals.RSA61UnitPowerVal
