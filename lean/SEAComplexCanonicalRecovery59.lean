import SEACanonicalKernelRecovery59
import SEAComplexActualVelu59
import SEAComplexKernelCoordinateSum59

set_option autoImplicit false
set_option maxHeartbeats 1200000
set_option linter.style.haveILetI false

/-! Every actual complex eta conjugate has a proved cyclic kernel in the
canonical j-model, recovered by the complete ODE host. Generators, target
coefficients and the coordinate sum are derived from the indexed quotient. -/
namespace Cryptopals.SEAComplexCanonicalRecovery59

open Complex UpperHalfPlane QuadraticTwistCount SEAElkiesCyclicKernel
open SEAEtaCanonicalModel59 SEACanonicalCurveTransport59 SEAVeluScaleCovariance59
open SEACanonicalKernelRecovery59 SEAFieldHostKernel59 SEAElkiesKernelIdentification
open SEAComplexJInvariant SEAComplexWeierstrassCurve
open SEAComplexMarkedKernel SEAComplexMarkedIsogeny SEAComplexIndexedDistribution59
open SEAComplexActualVelu59 SEAVeluCyclicFullSums59
open SEAComplexKernelCoordinateSum59 SEAEtaCurveTarget59 SEAEtaActualFourthTarget59
open SEAEtaModularDerivatives59 WeierstrassCurve WeierstrassCurve.Affine

noncomputable def sourceA (z : UpperHalfPlane) : ℂ := (sourceCurve z).a₄
noncomputable def sourceB (z : UpperHalfPlane) : ℂ := (sourceCurve z).a₆

instance sourceShortIsElliptic (z : UpperHalfPlane) :
    (shortCurve (sourceA z) (sourceB z)).IsElliptic := by
  change (sourceCurve z).IsElliptic
  infer_instance

theorem source_smooth (z : UpperHalfPlane) :
    cubicDiscriminant (sourceA z) (sourceB z) ≠ 0 :=
  short_curve_cubic_discriminant_nonzero _ _

theorem source_j (z : UpperHalfPlane) :
    jInvariant (sourceA z) (sourceB z) = jFunction z := by
  rw [short_curve_j]
  change (sourceCurve z).j = jFunction z
  rw [sourceCurve_j, j_agrees]

theorem source_a_nonzero (z : UpperHalfPlane) (four : SEAEtaLogDerivative59.e4 z ≠ 0) :
    sourceA z ≠ 0 := by
  rw [sourceA, source_a4]
  exact mul_ne_zero (mul_ne_zero (by norm_num) (pow_ne_zero _ period_scale_nonzero)) four

theorem source_b_nonzero (z : UpperHalfPlane) (six : e6 z ≠ 0) : sourceB z ≠ 0 := by
  rw [sourceB, source_a6]
  exact mul_ne_zero (mul_ne_zero (by norm_num) (pow_ne_zero _ period_scale_nonzero)) six

theorem indexed_generator (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell) (index : Option (Fin ell)) :
    ∃ d : Nat, ∃ P : (shortCurve (sourceA z) (sourceB z)).Point,
      0 < d ∧ ell = 2 * d + 1 ∧ addOrderOf P = ell ∧
        AddSubgroup.zmultiples P = (indexedCurveHom z ell Fact.out index).ker := by
  let H := (indexedCurveHom z ell Fact.out index).ker
  letI := indexedCurveKernelFintype z ell index
  have card : Nat.card H = ell :=
    (Nat.card_congr (latticeCosetsCurveKernelEquiv z ell index).toEquiv).symm.trans
      (indexed_lattice_cosets_card z ell index)
  obtain ⟨P, kernel, order⟩ := generator_of_prime_card ell H card
  obtain ⟨d, shape⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
  exact ⟨d, P, by omega, by omega, order, kernel⟩

theorem indexed_quotient_from_generator (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell) (index : Option (Fin ell))
    (P : (shortCurve (sourceA z) (sourceB z)).Point) (d : Nat)
    (order : addOrderOf P = 2 * d + 1)
    (kernel : AddSubgroup.zmultiples P = (indexedCurveHom z ell Fact.out index).ker) :
    letI := cyclicFintype (selfLift (sourceA z) (sourceB z) P) d
      (((selfLift _ _).addOrderOf_eq P).trans order)
    veluCurve (shortCurve (sourceA z) (sourceB z))
      (AddSubgroup.zmultiples (selfLift (sourceA z) (sourceB z) P)) =
      quotientCurve z ell index := by
  let lift := Point.equivBaseChangeSelf (sourceCurve z).toAffine
  let lifted : ((sourceCurve z)⁄ℂ).toAffine.Point := lift P
  letI := cyclicFintype lifted d ((lift.addOrderOf_eq P).trans order)
  letI := indexedLiftedKernelFintype z ell index
  have same : AddSubgroup.zmultiples lifted =
      indexedLiftedKernel z ell index := by
    have mapped := congrArg (AddSubgroup.map lift.toAddMonoidHom) kernel
    exact (AddMonoidHom.map_zmultiples lift.toAddMonoidHom P).symm.trans mapped
  have actual := quotient_curve_eq_actual_velu z ell large index
  change veluCurve (sourceCurve z).toAffine (AddSubgroup.zmultiples lifted) = quotientCurve z ell index
  exact (velu_curve_congr (sourceCurve z).toAffine same).trans actual.symm

noncomputable def canonicalIndexedKernel (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) : Polynomial ℂ :=
  let q := coordinateScale (sourceA z) (sourceB z)
  hostKernel ((ell - 1) / 2) ell (canonicalA (jFunction z)) (canonicalB (jFunction z))
    (q ^ 2 * (quotientCurve z ell index).a₄) (q ^ 3 * (quotientCurve z ell index).a₆)
    (q * (-(ell : ℂ) * periodScale * difference ell index z / 2))

theorem canonical_source_is_elliptic (z : UpperHalfPlane)
    (four : SEAEtaLogDerivative59.e4 z ≠ 0) (six : e6 z ≠ 0) :
    (shortCurve (canonicalA (jFunction z)) (canonicalB (jFunction z))).IsElliptic := by
  obtain ⟨u, root⟩ := canonical_root_unit (sourceA z) (sourceB z)
    (source_a_nonzero z four) (source_b_nonzero z six)
  haveI := canonical_is_elliptic (sourceA z) (sourceB z) (source_smooth z)
    (source_b_nonzero z six) u root
  rw [← source_j]
  infer_instance

theorem canonical_indexed_kernel_is_cyclic (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell) (index : Option (Fin ell))
    (four : SEAEtaLogDerivative59.e4 z ≠ 0) (six : e6 z ≠ 0) :
    ∃ P : (shortCurve (canonicalA (jFunction z)) (canonicalB (jFunction z))).Point,
      addOrderOf P = ell ∧
        canonicalIndexedKernel z ell index = cyclicKernel Point.xCoord P ((ell - 1) / 2) := by
  obtain ⟨d, P, positive, shape, order, kernel⟩ := indexed_generator z ell large index
  have oddOrder : addOrderOf P = 2 * d + 1 := order.trans shape
  have bNonzero := source_b_nonzero z six
  obtain ⟨u, root⟩ := canonical_root_unit (sourceA z) (sourceB z)
    (source_a_nonzero z four) bNonzero
  have recovered := canonical_host_kernel_eq (sourceA z) (sourceB z)
    (source_smooth z) bNonzero u root P d positive oddOrder
  have target := indexed_quotient_from_generator z ell large index P d oddOrder kernel
  have first := actual_half_kernel_x_sum z ell index P d oddOrder kernel
  dsimp only at target recovered
  rw [target] at recovered
  erw [first] at recovered
  have size : (ell - 1) / 2 = d := by omega
  dsimp only [canonicalIndexedKernel]
  rw [← source_j z, size]
  refine ⟨canonicalPointScale _ _ (source_smooth z) bNonzero u root P,
    (canonical_point_order _ _ (source_smooth z) bNonzero u root P).trans order, ?_⟩
  simpa only [← shape] using recovered

theorem canonical_indexed_kernel_divides (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell) (index : Option (Fin ell))
    (four : SEAEtaLogDerivative59.e4 z ≠ 0) (six : e6 z ≠ 0) :
    canonicalIndexedKernel z ell index ∣
      (SchoofTorsionRing.shortCurve (canonicalA (jFunction z))
        (canonicalB (jFunction z))).preΨ (ell : Int) := by
  obtain ⟨P, order, equal⟩ := canonical_indexed_kernel_is_cyclic z ell large index four six
  haveI := canonical_source_is_elliptic z four six
  rw [equal]
  have shape : ell = 2 * ((ell - 1) / 2) + 1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  have divides := cyclic_kernel_divides_psi _ _ P ((ell - 1) / 2) (order.trans shape)
  simpa only [← shape] using divides

theorem canonical_indexed_kernel_monic (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell) (index : Option (Fin ell))
    (four : SEAEtaLogDerivative59.e4 z ≠ 0) (six : e6 z ≠ 0) :
    (canonicalIndexedKernel z ell index).Monic := by
  obtain ⟨P, _, equal⟩ := canonical_indexed_kernel_is_cyclic z ell large index four six
  rw [equal]
  exact cyclic_kernel_monic Point.xCoord P _

theorem canonical_indexed_kernel_degree (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell) (index : Option (Fin ell))
    (four : SEAEtaLogDerivative59.e4 z ≠ 0) (six : e6 z ≠ 0) :
    (canonicalIndexedKernel z ell index).natDegree = (ell - 1) / 2 := by
  obtain ⟨P, _, equal⟩ := canonical_indexed_kernel_is_cyclic z ell large index four six
  rw [equal]
  exact cyclic_kernel_degree Point.xCoord P _

theorem canonical_indexed_kernel_annihilates (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell) (index : Option (Fin ell))
    (four : SEAEtaLogDerivative59.e4 z ≠ 0) (six : e6 z ≠ 0)
    (Q : (shortCurve (canonicalA (jFunction z)) (canonicalB (jFunction z))).Point)
    (nonzero : Q ≠ 0) (root : (canonicalIndexedKernel z ell index).eval (Point.xCoord Q) = 0) :
    ell • Q = 0 := by
  haveI := canonical_source_is_elliptic z four six
  obtain ⟨P, order, equal⟩ := canonical_indexed_kernel_is_cyclic z ell large index four six
  have shape : ell = 2 * ((ell - 1) / 2) + 1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  rw [equal] at root
  have member := (cyclic_kernel_root_iff P ((ell - 1) / 2) (order.trans shape)
    Point.xCoord Point.xCoord_neg (abscissa_fibers _ _) Q nonzero).mp root
  obtain ⟨n, hn⟩ := member
  rw [← hn, smul_comm, ← order, addOrderOf_nsmul_eq_zero, zsmul_zero]

theorem canonical_indexed_kernel_closed (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (large : 2 < ell) (index : Option (Fin ell))
    (four : SEAEtaLogDerivative59.e4 z ≠ 0) (six : e6 z ≠ 0)
    (Q : (shortCurve (canonicalA (jFunction z)) (canonicalB (jFunction z))).Point)
    (nonzero : Q ≠ 0) (root : (canonicalIndexedKernel z ell index).eval (Point.xCoord Q) = 0) :
    ∀ i : Fin ((ell - 1) / 2), (canonicalIndexedKernel z ell index).eval
      (Point.xCoord (halfPoint Q ((ell - 1) / 2) i)) = 0 := by
  haveI := canonical_source_is_elliptic z four six
  obtain ⟨P, order, equal⟩ := canonical_indexed_kernel_is_cyclic z ell large index four six
  have shape : ell = 2 * ((ell - 1) / 2) + 1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  have killed := canonical_indexed_kernel_annihilates z ell large index four six Q nonzero root
  have qOrder := SchoofTraceCRT.prime_torsion_exact_order ell Fact.out Q nonzero killed
  rw [equal] at root ⊢
  have member := (cyclic_kernel_root_iff P ((ell - 1) / 2) (order.trans shape)
    Point.xCoord Point.xCoord_neg (abscissa_fibers _ _) Q nonzero).mp root
  intro i
  apply (cyclic_kernel_root_iff P ((ell - 1) / 2) (order.trans shape)
    Point.xCoord Point.xCoord_neg (abscissa_fibers _ _) _
    (half_point_nonzero Q ((ell - 1) / 2) (qOrder.trans shape) i)).mpr
  exact (AddSubgroup.zmultiples P).nsmul_mem member (i.val + 1)

end Cryptopals.SEAComplexCanonicalRecovery59
