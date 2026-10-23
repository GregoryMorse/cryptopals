import SEAUniversalKernelClosure59
import SEAScalarCoordinates59
import SchoofDivisionRoots
import SEAElkiesDivisionAcceptance

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! A genuine prime cyclic x-kernel divides the homogeneous substitution
through every retained nonzero scalar. The proof uses actual multiples,
including nonvanishing of the scalar-coordinate denominator. -/
namespace Cryptopals.SEACyclicClosureIdentity59

open Polynomial QuadraticTwistCount SEAElkiesCyclicKernel SEAElkiesKernelIdentification
open SEAUniversalKernelClosure59 SEAScalarCoordinates59 WeierstrassCurve.Affine

variable {F : Type} [Field F] [DecidableEq F]

theorem cyclic_kernel_divides_scalar_substitution (a b : F) [(shortCurve a b).IsElliptic]
    (ell d n : ℕ) (prime : Nat.Prime ell) (shape : ell=2*d+1)
    (P : (shortCurve a b).Point) (order : addOrderOf P=ell)
    (positive : 0<n) (within : n≤d) :
    let K := cyclicKernel Point.xCoord P d
    K ∣ homogeneousSubstitution d K ((SchoofTorsionRing.shortCurve a b).Φ (n:Int))
      ((SchoofTorsionRing.shortCurve a b).ΨSq (n:Int)) := by
  let K := cyclicKernel Point.xCoord P d
  apply cyclic_kernel_divides_of_vanishing P d (order.trans shape) Point.xCoord (abscissa_fibers a b)
  intro i
  let Q := halfPoint P d i
  have qNZ : Q≠0 := half_point_nonzero P d (order.trans shape) i
  have killed : ell • Q=0 := by
    change ell • ((i.val+1) • P)=0
    rw [smul_comm, ← order, addOrderOf_nsmul_eq_zero, nsmul_zero]
  have qOrder : addOrderOf Q=ell := SchoofTraceCRT.prime_torsion_exact_order ell prime Q qNZ killed
  have multipleNZ : n • Q≠0 := by
    intro zero
    have divides : ell∣n := by
      rw [← qOrder, addOrderOf_dvd_iff_nsmul_eq_zero]
      exact zero
    have := Nat.le_of_dvd positive divides
    omega
  obtain ⟨denominatorNZ, coordinate⟩ :=
    nonzero_multiple_coordinates (SchoofTorsionRing.shortCurve a b) Q n qNZ multipleNZ
  rw [homogeneous_substitution_eval d K _ _ (le_of_eq (cyclic_kernel_degree Point.xCoord P d))
    (Point.xCoord Q) denominatorNZ]
  have root : K.eval (Point.xCoord (n • Q))=0 := by
    apply (cyclic_kernel_root_iff P d (order.trans shape) Point.xCoord Point.xCoord_neg
      (abscissa_fibers a b) (n • Q) multipleNZ).mpr
    have member : Q∈AddSubgroup.zmultiples P := ⟨((i.val+1:ℕ):ℤ), by
      change (((i.val+1:ℕ):ℤ) • P)=(i.val+1) • P
      rw [natCast_zsmul]⟩
    exact (AddSubgroup.zmultiples P).nsmul_mem member n
  erw [← (eq_div_iff denominatorNZ).mpr coordinate, root, mul_zero]

theorem factor_from_scalar_identities [IsAlgClosed F]
    (a b : F) [(shortCurve a b).IsElliptic] (d : ℕ) (positive : 0<d)
    (prime : Nat.Prime (2*d+1)) (K : Polynomial F) (monic : K.Monic) (degree : K.natDegree=d)
    (divides : K ∣ (SchoofTorsionRing.shortCurve a b).preΨ ((2*d+1:ℕ):Int))
    (identities : ∀ n : ℕ, 0<n → n≤d → K ∣ homogeneousSubstitution d K
      ((SchoofTorsionRing.shortCurve a b).Φ (n:Int))
      ((SchoofTorsionRing.shortCurve a b).ΨSq (n:Int))) :
    ∃ P : (shortCurve a b).Point, addOrderOf P=2*d+1 ∧ K=cyclicKernel Point.xCoord P d := by
  apply SEAElkiesDivisionAcceptance.checked_factor_from_division_and_closure
    a b d positive prime K monic degree divides
  intro P pNZ root i
  have killed := SEAElkiesDivisionAcceptance.annihilation_of_division_factor
    a b (2*d+1) (by omega) K divides P pNZ root
  have order := SchoofTraceCRT.prime_torsion_exact_order (2*d+1) prime P pNZ killed
  have multipleNZ : (i.val+1) • P≠0 := half_point_nonzero P d order i
  obtain ⟨denominatorNZ, coordinate⟩ := nonzero_multiple_coordinates
    (SchoofTorsionRing.shortCurve a b) P (i.val+1) pNZ multipleNZ
  obtain ⟨quotient, factor⟩ := identities (i.val+1) (by omega) (by have := i.isLt; omega)
  have vanishes : (homogeneousSubstitution d K
      ((SchoofTorsionRing.shortCurve a b).Φ ((i.val+1:ℕ):Int))
      ((SchoofTorsionRing.shortCurve a b).ΨSq ((i.val+1:ℕ):Int))).eval (Point.xCoord P)=0 := by
    rw [factor, Polynomial.eval_mul, root, zero_mul]
  rw [homogeneous_substitution_eval d K _ _ (le_of_eq degree) (Point.xCoord P) denominatorNZ] at vanishes
  have rootQuotient := (mul_eq_zero.mp vanishes).resolve_left (pow_ne_zero d denominatorNZ)
  have same := (eq_div_iff denominatorNZ).mpr coordinate
  exact (congrArg K.eval same).trans rootQuotient

end Cryptopals.SEACyclicClosureIdentity59
