import SEAAtkinCandidateLegendreWork
import Mathlib.NumberTheory.LegendreSymbol.Basic

set_option autoImplicit false
set_option Elab.async false

/-! The executed integer Euler decision is exactly the field nonsquare
predicate, including zero. Euler-validation errors are impossible on the
odd-prime domain established by the actual public argument guard. -/
namespace Cryptopals.SEAAtkinCandidateLegendreMeaning

open SEAAtkinCandidateLegendreWork SEAModularRootPowerWork

theorem power_value (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (raw : Int) :
    (powered host ell raw).value=(((raw : ZMod ell)^(eulerExponent ell)).val : Int) := by
  have canonical := SEAFieldPowerWork.compute_canonical host ell (Fact.out : Nat.Prime ell).pos raw (eulerExponent ell)
  have field := SEAFieldPowerWork.compute_field host ell (Fact.out : Nat.Prime ell).pos raw (eulerExponent ell)
  have representatives := congrArg (fun value : ZMod ell => (value.val : Int)) field
  rw [ZMod.val_intCast,Int.emod_eq_of_lt canonical.1 canonical.2] at representatives
  exact representatives

theorem negative_one_val (ell : Nat) [Fact (Nat.Prime ell)] : (-1 : ZMod ell).val=ell-1 := by
  cases ell with
  | zero => have positive := (Fact.out : Nat.Prime 0).pos; omega
  | succ ell => exact ZMod.val_neg_one ell

theorem integer_euler_iff (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (raw : Int) :
    (compute host ell raw).nonsquare=true ↔ (raw : ZMod ell)^(eulerExponent ell)=-1 := by
  change decide ((powered host ell raw).value=((ell-1 : Nat) : Int))=true ↔ _
  rw [decide_eq_true_eq,power_value,←negative_one_val ell]
  constructor
  · intro same
    apply ZMod.val_injective ell
    exact_mod_cast same
  · intro same; rw [same]

theorem field_euler_iff (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell) (value : ZMod ell) :
    value^(eulerExponent ell)=-1 ↔ ¬IsSquare value := by
  have odd : ell%2=1 := (Fact.out : Nat.Prime ell).eq_two_or_odd.resolve_left (by omega)
  have exponent : eulerExponent ell=ell/2 := by unfold eulerExponent; omega
  have distinct : (-1 : ZMod ell)≠1 := by
    intro same
    have small := (ZMod.neg_one_eq_one_iff (n:=ell)).mp same
    omega
  by_cases zero : value=0
  · subst value
    have positive : 0<eulerExponent ell := by unfold eulerExponent; omega
    simp only [zero_pow (by omega : eulerExponent ell≠0),IsSquare.zero,not_true_eq_false,iff_false]
    exact fun same => (neg_ne_zero.mpr (one_ne_zero : (1 : ZMod ell)≠0)) same.symm
  · rw [exponent]
    have options := ZMod.pow_div_two_eq_neg_one_or_one ell zero
    constructor
    · intro negative square
      exact distinct (negative.symm.trans ((ZMod.euler_criterion ell zero).mp square))
    · intro nonsquare
      rcases options with one | negative
      · exact False.elim (nonsquare ((ZMod.euler_criterion ell zero).mpr one))
      · exact negative

theorem nonsquare_exact (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell) (raw : Int) :
    (compute host ell raw).nonsquare=true ↔ ¬IsSquare (raw : ZMod ell) := by
  rw [integer_euler_iff,field_euler_iff ell large]

theorem discriminant_exact (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell) (trace determinant : Int) :
    (compute host ell (SEAAtkinCandidateDiscriminantWork.value trace determinant)).nonsquare=true ↔
      ¬IsSquare ((trace : ZMod ell)^2-4*(determinant : ZMod ell)) := by
  rw [nonsquare_exact host ell large,SEAAtkinCandidateDiscriminantWork.field_value]

end Cryptopals.SEAAtkinCandidateLegendreMeaning
