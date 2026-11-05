import SEAAtkinDegreeMeaning

set_option autoImplicit false
set_option Elab.async false

/-! A returned degree is the degree of every irreducible factor of the
original polynomial, not only an lcm of different factor degrees. -/
namespace Cryptopals.SEAAtkinDegreeFactorMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SEAAtkinDegreeInput

theorem accepted_factor_degree (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (level : 1≤ell)
    (order : Nat) (accepted : (SEAAtkinDegreeWork.compute host p ell input level).value=some order)
    (factor : (ZMod p)[X]) (irreducible : Irreducible factor)
    (divides : factor∣fromCoefficients (castCoefficients p input.cells)) : factor.natDegree=order := by
  let : Fact (Irreducible factor) := ⟨irreducible⟩
  let : NeZero factor.natDegree := NeZero.of_pos irreducible.natDegree_pos
  let K := AdjoinRoot factor
  let root : K := AdjoinRoot.root factor
  have rootOfFactor : aeval root factor=0 := by aesop
  have rootOfFiber : aeval root (fromCoefficients (castCoefficients p input.cells))=0 :=
    (irreducible.dvd_iff_aeval_eq_zero (b:=root) rootOfFactor).mpr divides
  have actual := SEAAtkinDegreeMeaning.accepted_root_orbit host p ell input level order accepted K root rootOfFiber
  have periodic : Function.IsPeriodicPt (fun value : K => value^Nat.card (ZMod p)) order root :=
    Function.isPeriodicPt_iff_minimalPeriod_dvd.mpr (by simpa only [actual] using dvd_refl order)
  have fixed := (SEAAtkinFiberOrbit.frobenius_period_iff_power root order).mp periodic
  have factorPeriod : factor∣X^(Nat.card (ZMod p))^order-X :=
    (irreducible.dvd_iff_aeval_eq_zero (b:=root) rootOfFactor).mp
      (by simpa only [map_sub,aeval_X_pow,aeval_X,sub_eq_zero] using fixed)
  have lower := irreducible.natDegree_dvd_of_dvd_X_pow_card_pow_sub_X factorPeriod
  have selfDivides : factor∣X^(Nat.card (ZMod p))^factor.natDegree-X :=
    irreducible.natDegree_dvd_iff_dvd_X_pow_card_pow_sub_X.mp (dvd_refl factor.natDegree)
  have evaluated := (irreducible.dvd_iff_aeval_eq_zero (b:=root) rootOfFactor).mpr selfDivides
  have selfFixed : root^(Nat.card (ZMod p))^factor.natDegree=root := by
    simpa only [map_sub,aeval_X_pow,aeval_X,sub_eq_zero] using evaluated
  have selfPeriodic := (SEAAtkinFiberOrbit.frobenius_period_iff_power root factor.natDegree).mpr selfFixed
  have upper : order∣factor.natDegree := by simpa only [actual] using selfPeriodic.minimalPeriod_dvd
  exact Nat.dvd_antisymm lower upper

end Cryptopals.SEAAtkinDegreeFactorMeaning
