import RSA61UnitPowerVal
import RSA61DirectLocalLog

set_option autoImplicit false
set_option Elab.async false

/-! Concrete residue form of the manual finite projected-log search.
Every power uses the handwritten natural-number modular-power routine. -/
namespace Cryptopals.RSA61DirectResidueLog

open ModularArithmetic
open RSA61UnitPowerVal
open RSA61DirectLocalLog

variable (n : Nat) [NeZero n]

def directResidue (base target : (ZMod n)ˣ)
    (period factor : Nat) : Option Nat :=
  if 0 < factor then
    (List.range factor).find? (fun index =>
      decide (powMod (powMod (base : ZMod n).val (period / factor) n)
        index n = powMod (target : ZMod n).val (period / factor) n))
  else none

theorem direct_residue_eq_group (base target : (ZMod n)ˣ)
    (period factor : Nat) :
    directResidue n base target period factor =
      directLocal base target period factor := by
  by_cases positive : 0 < factor
  · simp only [directResidue, directLocal, ite_eq_left positive,
      ExecutableBoundedLog.babyLookup]
    congr 1
    funext index
    have equivalence := projected_power_eq_iff n base target
      (period / factor) index
    by_cases left : powMod (powMod (base : ZMod n).val
        (period / factor) n) index n =
        powMod (target : ZMod n).val (period / factor) n
    · have right := equivalence.mp left
      simp only [left, right, decide_true]
    · have right : ¬((base ^ (period / factor)) ^ index =
          target ^ (period / factor)) :=
        fun same => left (equivalence.mpr same)
      simp only [left, right, decide_false]
  · simp only [directResidue, directLocal, ite_eq_right positive]

end Cryptopals.RSA61DirectResidueLog
