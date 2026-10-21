import SEAThreeTraceCharacteristic

set_option autoImplicit false

namespace Cryptopals.SEAThreeTraceBridge

open SEAThreeGenericAutomorphism SEAThreeFiniteFrobenius
open SEAThreeFrobeniusPoint SEAThreeProjectiveMatrixAction

/-- Restrict an additive characteristic equation to any torsion subgroup. -/
theorem torsion_characteristic
    {A : Type*} [AddCommGroup A]
    (f : A ≃+ A) (n : ℤ) (q : ℕ) (t : ℤ)
    (characteristic : ∀ x : A,
      f (f x) + q • x = t • f x)
    (x : AddSubgroup.torsionBy A n) :
    let ft := f.torsionByCongr n
    ft (ft x) + q • x = t • ft x := by
  apply Subtype.ext
  simpa [AddEquiv.torsionByCongr] using characteristic x.1

/-- Conjugating the restricted action into a torsion basis preserves
its characteristic equation, with scalars reduced in `ZMod 3`. -/
theorem coordinate_characteristic_from_torsion
    {A : Type*} [AddCommGroup A]
    (f : A ≃+ A)
    (basis : AddSubgroup.torsionBy A (3 : ℤ) ≃+
      (ZMod 3 × ZMod 3))
    (q : ℕ) (t : ℤ)
    (characteristic : ∀ x : A,
      f (f x) + q • x = t • f x)
    (v : ZMod 3 × ZMod 3) :
    let e := ((basis.symm.trans (f.torsionByCongr 3)).trans basis)
    e (e v) + (q : ZMod 3) • v = (t : ZMod 3) • e v := by
  let ft := f.torsionByCongr (3 : ℤ)
  let e := ((basis.symm.trans ft).trans basis)
  have h := congrArg basis
    (torsion_characteristic f 3 q t characteristic (basis.symm v))
  simp only [map_add, map_nsmul, map_zsmul,
    AddEquiv.apply_symm_apply] at h
  simpa [Nat.cast_smul_eq_nsmul, Int.cast_smul_eq_zsmul,
    e, ft, AddEquiv.trans_apply] using h

end Cryptopals.SEAThreeTraceBridge
