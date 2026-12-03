import PrattConstruct
import CyclicAffineFibers
import Mathlib.Data.ZMod.Units

set_option autoImplicit false
set_option Elab.async false

/-! The finite-field power enumeration needs only primality and exact
generator order; it does not depend on a particular Pratt tree encoding. -/
namespace Cryptopals.LucasPowerUnique61

open ModularArithmetic

private theorem residue_value (n witness exponent : Nat) (positive : 0 < n) :
    ((witness : ZMod n) ^ exponent).val = powMod witness exponent n := by
  have : NeZero n := ⟨positive.ne'⟩
  rw [← Nat.cast_pow, ZMod.val_natCast, powMod_eq]

theorem modular_powers_equal_iff (n witness left right : Nat)
    (prime : n.Prime) (exactOrder : orderOf (witness : ZMod n) = n - 1) :
    powMod witness left n = powMod witness right n ↔
      left % (n - 1) = right % (n - 1) := by
  have : NeZero n := ⟨prime.ne_zero⟩
  have finite : IsOfFinOrder (witness : ZMod n) := orderOf_pos_iff.mp (by
    rw [exactOrder]
    exact Nat.sub_pos_of_lt prime.one_lt)
  rw [← residue_value n witness left prime.pos,
    ← residue_value n witness right prime.pos]
  rw [(ZMod.val_injective n).eq_iff, finite.pow_inj_mod, exactOrder]

theorem nonzero_power_bounds (n witness exponent : Nat)
    (prime : n.Prime) (exactOrder : orderOf (witness : ZMod n) = n - 1) :
    0 < powMod witness exponent n ∧ powMod witness exponent n < n := by
  have : Fact n.Prime := ⟨prime⟩
  have unit : IsUnit (witness : ZMod n) :=
    (orderOf_pos_iff.mp (by
      rw [exactOrder]
      exact Nat.sub_pos_of_lt prime.one_lt)).isUnit
  refine ⟨?_, powMod_bound _ _ _ prime.pos⟩
  rw [← residue_value n witness exponent prime.pos, Nat.pos_iff_ne_zero]
  exact fun zero => (unit.pow exponent).ne_zero
    (ZMod.val_injective n (zero.trans ZMod.val_zero.symm))

theorem canonical_power_unique (n witness residue : Nat)
    (prime : n.Prime) (exactOrder : orderOf (witness : ZMod n) = n - 1)
    (positive : 0 < residue) (canonical : residue < n) :
    ∃! exponent : Fin (n - 1), powMod witness exponent.val n = residue := by
  let index (exponent : Fin (n - 1)) : Fin (n - 1) :=
    ⟨powMod witness exponent.val n - 1, by
      have bounds := nonzero_power_bounds n witness exponent.val prime exactOrder
      omega⟩
  have injective : Function.Injective index := by
    intro left right equal
    have values := congrArg Fin.val equal
    change powMod witness left.val n - 1 =
      powMod witness right.val n - 1 at values
    have leftBounds := nonzero_power_bounds n witness left.val prime exactOrder
    have rightBounds := nonzero_power_bounds n witness right.val prime exactOrder
    have residues := (modular_powers_equal_iff n witness left.val right.val
      prime exactOrder).mp (by omega)
    exact Fin.ext (by simpa only [Nat.mod_eq_of_lt left.isLt,
      Nat.mod_eq_of_lt right.isLt] using residues)
  have onto : Function.Surjective index := Finite.injective_iff_surjective.mp injective
  obtain ⟨exponent, found⟩ := onto ⟨residue - 1, by omega⟩
  have foundValue : powMod witness exponent.val n - 1 = residue - 1 :=
    congrArg Fin.val found
  have bounds := nonzero_power_bounds n witness exponent.val prime exactOrder
  refine ⟨exponent, by omega, fun other equals => injective ?_⟩
  apply Fin.ext
  change powMod witness other.val n - 1 =
    powMod witness exponent.val n - 1
  omega

end Cryptopals.LucasPowerUnique61
