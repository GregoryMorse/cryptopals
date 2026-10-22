import SEAElkiesCyclicKernel
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.Point.Galois
import Mathlib.FieldTheory.Finite.Basic
import Mathlib.FieldTheory.IsAlgClosed.AlgebraicClosure
import Mathlib.Algebra.Polynomial.Eval.Subring

set_option autoImplicit false

/-! Frobenius acts on actual cyclic-kernel polynomials, not on postulated
eta labels. A monic odd-order x-kernel determines its subgroup, so its
coefficient Frobenius orbit is exactly the subgroup's orbit. -/
namespace Cryptopals.SEACyclicKernelFrobenius59

open Polynomial SEAElkiesCyclicKernel
open WeierstrassCurve WeierstrassCurve.Affine

theorem point_x_fibers {K : Type*} [Field K] [DecidableEq K]
    (C : WeierstrassCurve.Affine K) (P Q : C.Point)
    (nonzeroP : P ≠ 0) (nonzeroQ : Q ≠ 0)
    (same : Point.xCoord P = Point.xCoord Q) : P = Q ∨ P = -Q := by
  cases P with
  | zero => exact (nonzeroP rfl).elim
  | some x y h =>
    cases Q with
    | zero => exact (nonzeroQ rfl).elim
    | some u v h' =>
      apply Point.eq_or_eq_neg_of_xRep_eq_xRep
      simpa only [Point.xRep_some, Point.xCoord_some,
        Matrix.vecCons_inj, and_true] using same

theorem map_cyclic_kernel
    {G H K L : Type*} [AddCommGroup G] [AddCommGroup H]
    [CommRing K] [CommRing L]
    (f : G →+ H) (sigma : K →+* L) (x : G → K) (y : H → L)
    (natural : ∀ Q, y (f Q) = sigma (x Q)) (P : G) (d : Nat) :
    (cyclicKernel x P d).map sigma = cyclicKernel y (f P) d := by
  classical
  simp only [cyclicKernel, Polynomial.map_prod, Polynomial.map_sub,
    Polynomial.map_X, Polynomial.map_C]
  apply Finset.prod_congr rfl
  intro i _
  congr 2
  simpa only [halfPoint, map_nsmul] using (natural ((i.val + 1) • P)).symm

theorem cyclic_kernel_eq_iff
    {G K : Type*} [AddCommGroup G] [DecidableEq G] [Field K]
    (x : G → K) (opposite : ∀ Q, x (-Q) = x Q)
    (fibers : ∀ Q R, Q ≠ 0 → R ≠ 0 → x Q = x R → Q = R ∨ Q = -R)
    (P Q : G) (d : Nat)
    (orderP : addOrderOf P = 2 * d + 1) (orderQ : addOrderOf Q = 2 * d + 1) :
    cyclicKernel x P d = cyclicKernel x Q d ↔
      AddSubgroup.zmultiples P = AddSubgroup.zmultiples Q := by
  constructor
  · intro same
    apply AddSubgroup.ext
    intro R
    by_cases zero : R = 0
    · subst R
      simp
    · rw [← cyclic_kernel_root_iff P d orderP x opposite fibers R zero,
        ← cyclic_kernel_root_iff Q d orderQ x opposite fibers R zero, same]
  · intro same
    apply checked_closure_identifies_kernel Q d orderQ x fibers
      (cyclicKernel x P d) (cyclic_kernel_monic x P d) (cyclic_kernel_degree x P d)
    intro i
    apply (cyclic_kernel_root_iff P d orderP x opposite fibers
      (halfPoint Q d i) (half_point_nonzero Q d orderQ i)).mpr
    rw [same]
    exact ((cyclic_nonzero_iff_half_sign Q d orderQ (halfPoint Q d i)).mpr
      ⟨i, Or.inl rfl⟩).1

theorem mapped_kernel_eq_iff
    {G K : Type*} [AddCommGroup G] [DecidableEq G] [Field K]
    (f : G ≃+ G) (sigma : K ≃+* K) (x : G → K)
    (natural : ∀ Q, x (f Q) = sigma (x Q))
    (opposite : ∀ Q, x (-Q) = x Q)
    (fibers : ∀ Q R, Q ≠ 0 → R ≠ 0 → x Q = x R → Q = R ∨ Q = -R)
    (P Q : G) (d : Nat)
    (orderP : addOrderOf P = 2 * d + 1) (orderQ : addOrderOf Q = 2 * d + 1) :
    (cyclicKernel x P d).map sigma.toRingHom = cyclicKernel x Q d ↔
      AddSubgroup.map f.toAddMonoidHom (AddSubgroup.zmultiples P) =
        AddSubgroup.zmultiples Q := by
  rw [map_cyclic_kernel f.toAddMonoidHom sigma.toRingHom x x natural P d]
  rw [f.toAddMonoidHom.map_zmultiples]
  exact cyclic_kernel_eq_iff x opposite fibers (f P) Q d
    ((f.addOrderOf_eq P).trans orderP) orderQ

theorem polynomial_descends_of_p_power_coefficients
    (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [Algebra (ZMod p) K] [CharP K p]
    (H : K[X]) (fixed : ∀ n, (H.coeff n) ^ p = H.coeff n) :
    ∃ base : (ZMod p)[X], base.map (algebraMap (ZMod p) K) = H := by
  have inRange : H ∈ (Polynomial.mapRingHom (algebraMap (ZMod p) K)).range := by
    apply (Polynomial.mem_map_range (algebraMap (ZMod p) K)).mpr
    intro n
    have member := (Subfield.mem_bot_iff_pow_eq_self K p).mpr (fixed n)
    obtain ⟨value, equal⟩ := (mem_bot_iff_intCast p K).mp member
    exact ⟨(value : ZMod p), by simpa only [map_intCast] using equal⟩
  exact inRange

abbrev Ω (p : Nat) [Fact (Nat.Prime p)] := AlgebraicClosure (ZMod p)

noncomputable def gamma (p : Nat) [Fact (Nat.Prime p)] : Ω p ≃ₐ[ZMod p] Ω p :=
  FiniteField.frobeniusAlgEquivOfAlgebraic (ZMod p) (Ω p)

variable (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    (W : WeierstrassCurve (ZMod p))

noncomputable def pointFrobenius : (W⁄(Ω p)).toAffine.Point ≃+
    (W⁄(Ω p)).toAffine.Point :=
  Multiplicative.toAdd (W.pointGaloisAction (gamma p))

theorem kernel_frobenius_naturality (P : (W⁄(Ω p)).toAffine.Point) (d : Nat) :
    (cyclicKernel Point.xCoord P d).map (gamma p : Ω p →+* Ω p) =
      cyclicKernel Point.xCoord (pointFrobenius p W P) d := by
  apply map_cyclic_kernel (pointFrobenius p W).toAddMonoidHom
    (gamma p : Ω p →+* Ω p) Point.xCoord Point.xCoord _ P d
  intro Q
  simp [pointFrobenius]

theorem kernel_frobenius_fixed_iff
    (P : (W⁄(Ω p)).toAffine.Point) (d : Nat)
    (order : addOrderOf P = 2 * d + 1) :
    (cyclicKernel Point.xCoord P d).map (gamma p : Ω p →+* Ω p) =
        cyclicKernel Point.xCoord P d ↔
      AddSubgroup.map (pointFrobenius p W).toAddMonoidHom
        (AddSubgroup.zmultiples P) = AddSubgroup.zmultiples P := by
  exact mapped_kernel_eq_iff (pointFrobenius p W) (gamma p).toRingEquiv
    Point.xCoord (by intro Q; simp [pointFrobenius]) Point.xCoord_neg
    (point_x_fibers _) P P d order order

theorem stable_kernel_descends
    (P : (W⁄(Ω p)).toAffine.Point) (d : Nat)
    (order : addOrderOf P = 2 * d + 1)
    (stable : AddSubgroup.map (pointFrobenius p W).toAddMonoidHom
      (AddSubgroup.zmultiples P) = AddSubgroup.zmultiples P) :
    ∃ base : (ZMod p)[X], base.map (algebraMap (ZMod p) (Ω p)) =
      cyclicKernel Point.xCoord P d := by
  have fixed := (kernel_frobenius_fixed_iff p W P d order).mpr stable
  apply polynomial_descends_of_p_power_coefficients p _
  intro n
  have coefficient := congrArg (fun H : (Ω p)[X] => H.coeff n) fixed
  rw [Polynomial.coeff_map] at coefficient
  change gamma p ((cyclicKernel Point.xCoord P d).coeff n) = _ at coefficient
  simpa only [gamma, FiniteField.coe_frobeniusAlgEquivOfAlgebraic,
    ZMod.card] using coefficient

theorem kernel_descends_iff
    (P : (W⁄(Ω p)).toAffine.Point) (d : Nat)
    (order : addOrderOf P = 2 * d + 1) :
    (∃ base : (ZMod p)[X], base.map (algebraMap (ZMod p) (Ω p)) =
      cyclicKernel Point.xCoord P d) ↔
      AddSubgroup.map (pointFrobenius p W).toAddMonoidHom
        (AddSubgroup.zmultiples P) = AddSubgroup.zmultiples P := by
  constructor
  · rintro ⟨base, equal⟩
    apply (kernel_frobenius_fixed_iff p W P d order).mp
    rw [← equal, Polynomial.map_map]
    congr 1
    ext value
    exact (gamma p).commutes value
  · exact stable_kernel_descends p W P d order

noncomputable def pointFrobeniusPower (n : Nat) :
    (W⁄(Ω p)).toAffine.Point ≃+ (W⁄(Ω p)).toAffine.Point :=
  Multiplicative.toAdd (W.pointGaloisAction (gamma p ^ n))

omit [DecidableEq (Ω p)] in
theorem frobenius_power_apply (n : Nat) (value : Ω p) :
    (gamma p ^ n) value = value ^ (p ^ n) := by
  rw [AlgEquiv.coe_pow]
  unfold gamma
  rw [FiniteField.coe_frobeniusAlgEquivOfAlgebraic_iterate, ZMod.card]

/-- Polynomial coefficient orbits distinguish actual cyclic kernels at
every iterate, rather than only testing whether a chosen root is fixed. -/
theorem kernel_frobenius_orbit_iff
    (P Q : (W⁄(Ω p)).toAffine.Point) (d n : Nat)
    (orderP : addOrderOf P = 2 * d + 1)
    (orderQ : addOrderOf Q = 2 * d + 1) :
    (cyclicKernel Point.xCoord P d).map (gamma p ^ n).toAlgHom.toRingHom =
        cyclicKernel Point.xCoord Q d ↔
      AddSubgroup.map (pointFrobeniusPower p W n).toAddMonoidHom
        (AddSubgroup.zmultiples P) = AddSubgroup.zmultiples Q := by
  exact mapped_kernel_eq_iff (pointFrobeniusPower p W n)
    (gamma p ^ n).toRingEquiv Point.xCoord
    (by
      intro R
      change Point.xCoord
        (Multiplicative.toAdd (W.pointGaloisAction (gamma p ^ n)) R) = _
      rw [WeierstrassCurve.pointGaloisAction_apply]
      simp only [Point.xCoord_map]
      rfl) Point.xCoord_neg
    (point_x_fibers _) P Q d orderP orderQ

/-- The subgroup's period is exactly the simultaneous coefficient
Frobenius period, with no distinct-eta or scalar-root hypothesis. -/
theorem kernel_frobenius_period_iff
    (P : (W⁄(Ω p)).toAffine.Point) (d n : Nat)
    (order : addOrderOf P = 2 * d + 1) :
    (∀ i, (cyclicKernel Point.xCoord P d).coeff i ^ (p ^ n) =
        (cyclicKernel Point.xCoord P d).coeff i) ↔
      AddSubgroup.map (pointFrobeniusPower p W n).toAddMonoidHom
        (AddSubgroup.zmultiples P) = AddSubgroup.zmultiples P := by
  rw [← kernel_frobenius_orbit_iff p W P P d n order order]
  constructor
  · intro fixed
    apply Polynomial.ext
    intro i
    rw [Polynomial.coeff_map]
    change (gamma p ^ n) ((cyclicKernel Point.xCoord P d).coeff i) = _
    rw [frobenius_power_apply]
    exact fixed i
  · intro fixed i
    have coefficient := congrArg (fun H : (Ω p)[X] => H.coeff i) fixed
    rw [Polynomial.coeff_map] at coefficient
    change (gamma p ^ n) ((cyclicKernel Point.xCoord P d).coeff i) = _ at coefficient
    rwa [frobenius_power_apply] at coefficient

end Cryptopals.SEACyclicKernelFrobenius59
