import SEACompiledRecoveryAcceptance59
import SEACompiledKernelNaturality59
import SEACyclicKernelFrobenius59

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! The computed kernel at an accepted generic eta root determines a
unique actual subgroup. Over the prime field its Frobenius orbit is the
orbit of that subgroup, without assuming an eta-root/kernel bijection. -/
namespace Cryptopals.SEAComputedSubgroupFrobenius59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEAEtaRationalExpression59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59 SEACompiledDivisionTransfer59
open SEACompiledRecoveryAcceptance59 SEACompiledKernelNaturality59 SEAEtaExpressionNaturality59
open SEAElkiesCyclicKernel SEACyclicKernelFrobenius59

noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

variable (p : ℕ) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]

def canonicalCurve (j : ZMod p) : WeierstrassCurve (ZMod p) :=
  SchoofTorsionRing.shortCurve (canonicalA j) (canonicalB j)

omit [DecidableEq (Ω p)] in
theorem base_canonical_curve (j : ZMod p) :
    (canonicalCurve p j)⁄(Ω p) = SchoofTorsionRing.shortCurve
      (canonicalA (algebraMap (ZMod p) (Ω p) j))
      (canonicalB (algebraMap (ZMod p) (Ω p) j)) := by
  simp [canonicalCurve, SchoofTorsionRing.shortCurve, WeierstrassCurve.baseChange,
    WeierstrassCurve.map, canonicalA, canonicalB]
  simp only [map_ofNat]
  trivial

theorem accepted_base_kernel (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* Ω p) (x : Ω p) (j : ZMod p)
    (root : (SEAEtaUniversalNewton59.fiber ell terms (algebraMap (ZMod p) (Ω p) j)).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom
      (Polynomial.eval₂RingHom f (algebraMap (ZMod p) (Ω p) j)) x) (branchWitness ell terms)) :
    ∃ P : ((canonicalCurve p j)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      specializedKernel ell terms f x (algebraMap (ZMod p) (Ω p) j)=
        cyclicKernel Point.xCoord P ((ell-1)/2) := by
  rw [base_canonical_curve]
  exact accepted_generic_kernel_is_cyclic zeta ell terms primitive large f x _ root accepted

theorem base_kernel_unique (ell terms : ℕ) [Fact (Nat.Prime ell)] (large : 2<ell)
    (f : Coefficients ell →+* Ω p) (x : Ω p) (j : ZMod p)
    (P Q : ((canonicalCurve p j)⁄(Ω p)).toAffine.Point)
    (orderP : addOrderOf P=ell) (orderQ : addOrderOf Q=ell)
    (kernelP : specializedKernel ell terms f x (algebraMap (ZMod p) (Ω p) j)=
      cyclicKernel Point.xCoord P ((ell-1)/2))
    (kernelQ : specializedKernel ell terms f x (algebraMap (ZMod p) (Ω p) j)=
      cyclicKernel Point.xCoord Q ((ell-1)/2)) :
    AddSubgroup.zmultiples P=AddSubgroup.zmultiples Q := by
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  exact (cyclic_kernel_eq_iff Point.xCoord Point.xCoord_neg (point_x_fibers _)
    P Q ((ell-1)/2) (orderP.trans shape) (orderQ.trans shape)).mp (kernelP.symm.trans kernelQ)

omit [DecidableEq (Ω p)] in
theorem computed_kernel_frobenius (ell terms n : ℕ) (f : Coefficients ell →+* Ω p)
    (x : Ω p) (j : ZMod p) :
    (specializedKernel ell terms f x (algebraMap (ZMod p) (Ω p) j)).map
        (gamma p ^ n).toAlgHom.toRingHom =
      specializedKernel ell terms f (x^(p^n)) (algebraMap (ZMod p) (Ω p) j) := by
  rw [specialized_kernel_map,
    coefficient_maps_unique ell ((gamma p ^ n).toAlgHom.toRingHom.comp f) f]
  change specializedKernel ell terms f ((gamma p ^ n) x)
    ((gamma p ^ n) (algebraMap (ZMod p) (Ω p) j)) = _
  rw [(gamma p ^ n).commutes, frobenius_power_apply]

theorem computed_subgroup_frobenius (ell terms n : ℕ)
    [Fact (Nat.Prime ell)] (large : 2<ell) (f : Coefficients ell →+* Ω p)
    (x : Ω p) (j : ZMod p)
    (P Q : ((canonicalCurve p j)⁄(Ω p)).toAffine.Point)
    (orderP : addOrderOf P=ell) (orderQ : addOrderOf Q=ell)
    (kernelP : specializedKernel ell terms f x (algebraMap (ZMod p) (Ω p) j)=
      cyclicKernel Point.xCoord P ((ell-1)/2))
    (kernelQ : specializedKernel ell terms f (x^(p^n)) (algebraMap (ZMod p) (Ω p) j)=
      cyclicKernel Point.xCoord Q ((ell-1)/2)) :
    AddSubgroup.map (pointFrobeniusPower p (canonicalCurve p j) n).toAddMonoidHom
      (AddSubgroup.zmultiples P)=AddSubgroup.zmultiples Q := by
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  apply (kernel_frobenius_orbit_iff p (canonicalCurve p j) P Q ((ell-1)/2) n
    (orderP.trans shape) (orderQ.trans shape)).mp
  rw [← kernelP, computed_kernel_frobenius, kernelQ]

omit [DecidableEq (Ω p)] in
theorem generic_acceptance_frobenius_iff (ell terms n : ℕ) (f : Coefficients ell →+* Ω p)
    (x : Ω p) (j : ZMod p) :
    Good (Polynomial.eval₂RingHom
      (Polynomial.eval₂RingHom f (algebraMap (ZMod p) (Ω p) j)) (x^(p^n)))
        (branchWitness ell terms) ↔
      Good (Polynomial.eval₂RingHom
        (Polynomial.eval₂RingHom f (algebraMap (ZMod p) (Ω p) j)) x)
        (branchWitness ell terms) := by
  let sigma : Ω p →+* Ω p := (gamma p ^ n).toAlgHom.toRingHom
  have invariant := good_comp_iff
    (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f (algebraMap (ZMod p) (Ω p) j)) x)
    sigma (branchWitness ell terms)
  rw [nested_evaluation_comp, coefficient_maps_unique ell (sigma.comp f) f] at invariant
  change Good (Polynomial.eval₂RingHom
    (Polynomial.eval₂RingHom f ((gamma p ^ n) (algebraMap (ZMod p) (Ω p) j)))
      ((gamma p ^ n) x)) (branchWitness ell terms) ↔ _ at invariant
  simpa only [(gamma p ^ n).commutes, frobenius_power_apply] using invariant

omit [DecidableEq (Ω p)] in
theorem generic_root_frobenius (ell terms n : ℕ) (f : Coefficients ell →+* Ω p)
    (x : Ω p) (j : ZMod p)
    (root : (SEAEtaUniversalNewton59.fiber ell terms (algebraMap (ZMod p) (Ω p) j)).IsRoot x) :
    (SEAEtaUniversalNewton59.fiber ell terms (algebraMap (ZMod p) (Ω p) j)).IsRoot (x^(p^n)) := by
  have mapped := root_map ell terms f (gamma p ^ n).toAlgHom.toRingHom x _ root
  change (SEAEtaUniversalNewton59.fiber ell terms
    ((gamma p ^ n) (algebraMap (ZMod p) (Ω p) j))).IsRoot ((gamma p ^ n) x) at mapped
  simpa only [(gamma p ^ n).commutes, frobenius_power_apply] using mapped

theorem accepted_generic_frobenius_orbit (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* Ω p) (x : Ω p) (j : ZMod p)
    (root : (SEAEtaUniversalNewton59.fiber ell terms (algebraMap (ZMod p) (Ω p) j)).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom
      (Polynomial.eval₂RingHom f (algebraMap (ZMod p) (Ω p) j)) x) (branchWitness ell terms)) :
    ∃ P : ((canonicalCurve p j)⁄(Ω p)).toAffine.Point, addOrderOf P=ell ∧
      specializedKernel ell terms f x (algebraMap (ZMod p) (Ω p) j)=
        cyclicKernel Point.xCoord P ((ell-1)/2) ∧
      ∀ n : ℕ,
        (SEAEtaUniversalNewton59.fiber ell terms (algebraMap (ZMod p) (Ω p) j)).IsRoot (x^(p^n)) ∧
        Good (Polynomial.eval₂RingHom
          (Polynomial.eval₂RingHom f (algebraMap (ZMod p) (Ω p) j)) (x^(p^n)))
          (branchWitness ell terms) ∧
        specializedKernel ell terms f (x^(p^n)) (algebraMap (ZMod p) (Ω p) j)=
          cyclicKernel Point.xCoord (pointFrobeniusPower p (canonicalCurve p j) n P) ((ell-1)/2) := by
  obtain ⟨P, order, kernel⟩ := accepted_base_kernel p zeta ell terms primitive large f x j root accepted
  refine ⟨P, order, kernel, ?_⟩
  intro n
  refine ⟨generic_root_frobenius p ell terms n f x j root,
    (generic_acceptance_frobenius_iff p ell terms n f x j).mpr accepted, ?_⟩
  rw [← computed_kernel_frobenius, kernel]
  apply map_cyclic_kernel (pointFrobeniusPower p (canonicalCurve p j) n).toAddMonoidHom
    (gamma p ^ n).toAlgHom.toRingHom Point.xCoord Point.xCoord _ P ((ell-1)/2)
  intro Q
  change Point.xCoord
    (Multiplicative.toAdd ((canonicalCurve p j).pointGaloisAction (gamma p ^ n)) Q) = _
  rw [WeierstrassCurve.pointGaloisAction_apply]
  simp only [Point.xCoord_map]
  rfl

theorem computed_kernel_period_iff (ell terms n : ℕ)
    [Fact (Nat.Prime ell)] (large : 2<ell) (f : Coefficients ell →+* Ω p)
    (x : Ω p) (j : ZMod p)
    (P : ((canonicalCurve p j)⁄(Ω p)).toAffine.Point) (order : addOrderOf P=ell)
    (kernel : specializedKernel ell terms f x (algebraMap (ZMod p) (Ω p) j)=
      cyclicKernel Point.xCoord P ((ell-1)/2)) :
    specializedKernel ell terms f (x^(p^n)) (algebraMap (ZMod p) (Ω p) j)=
        specializedKernel ell terms f x (algebraMap (ZMod p) (Ω p) j) ↔
      AddSubgroup.map (pointFrobeniusPower p (canonicalCurve p j) n).toAddMonoidHom
        (AddSubgroup.zmultiples P)=AddSubgroup.zmultiples P := by
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  rw [← computed_kernel_frobenius, kernel]
  exact kernel_frobenius_orbit_iff p (canonicalCurve p j) P P ((ell-1)/2) n
    (order.trans shape) (order.trans shape)

end Cryptopals.SEAComputedSubgroupFrobenius59
