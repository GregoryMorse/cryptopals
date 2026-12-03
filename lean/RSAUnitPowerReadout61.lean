import ModularArithmetic
import Mathlib.Data.ZMod.Units
import Mathlib.Data.Int.ModEq

set_option autoImplicit false
set_option Elab.async false

/-! Lift a computed local exponent congruence to the modular-power
readout of the source signature and target message. -/
namespace Cryptopals.RSAUnitPowerReadout61

open ModularArithmetic

theorem local_power_readout (n signature message period exponent : Nat)
    [NeZero n] (base target : (ZMod n)ˣ) (output : Int)
    (baseValue : (base : ZMod n) = signature)
    (targetValue : (target : ZMod n) = message)
    (baseOrder : orderOf base = period)
    (targetPower : target = base ^ exponent)
    (nonnegative : 0 ≤ output)
    (congruence : output ≡ (exponent : Int) [ZMOD (period : Int)]) :
    powMod signature output.toNat n = message % n := by
  have outputCast : (output.toNat : Int) = output :=
    Int.toNat_of_nonneg nonnegative
  have congruenceNat : output.toNat % period = exponent % period := by
    apply Int.natCast_modEq_iff.mp
    simpa only [outputCast] using congruence
  have power : base ^ output.toNat = target := by
    calc
      base ^ output.toNat = base ^ (output.toNat % period) := by
        rw [← baseOrder]
        exact (pow_mod_orderOf base output.toNat).symm
      _ = base ^ (exponent % period) := by rw [congruenceNat]
      _ = base ^ exponent := by
        rw [← baseOrder]
        exact pow_mod_orderOf base exponent
      _ = target := targetPower.symm
  have fieldPower := congrArg (fun unit : (ZMod n)ˣ => (unit : ZMod n)) power
  simp only [Units.val_pow_eq_pow_val, baseValue, targetValue] at fieldPower
  have values := congrArg ZMod.val fieldPower
  simpa only [← Nat.cast_pow, ZMod.val_natCast, powMod_eq] using values

end Cryptopals.RSAUnitPowerReadout61
