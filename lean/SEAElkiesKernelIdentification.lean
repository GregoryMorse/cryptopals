import SEAElkiesCyclicKernel
import SEAElkiesKernel
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.BaseChange

/-! Whole-kernel identification for the general Elkies acceptance checks.
The assumptions describe annihilation and closure of every root point,
not a proposed curve order or an oracle supplying a cyclic subgroup.
The mutable quotient program still needs a separate source refinement.
-/
namespace Cryptopals.SEAElkiesKernelIdentification

open Polynomial WeierstrassCurve.Affine
open QuadraticTwistCount SEAElkiesCyclicKernel

variable {K : Type*} [Field K] [DecidableEq K]

omit [DecidableEq K] in
theorem abscissa_agrees (a b : K) (point : (shortCurve a b).Point) :
    SchoofTorsionFibers.xCoord a b point = Point.xCoord point := by
  cases point <;> rfl

theorem abscissa_fibers (a b : K) [(shortCurve a b).IsElliptic]
    (P Q : (shortCurve a b).Point) (first : P ≠ 0) (second : Q ≠ 0)
    (same : Point.xCoord P = Point.xCoord Q) : P = Q ∨ P = -Q := by
  apply SchoofTorsionFibers.xCoord_fiber_eq_or_neg a b P Q first second
  simpa only [abscissa_agrees] using same

theorem checked_kernel_eq (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (d : Nat) (order : addOrderOf point = 2*d+1)
    (kernel : K[X]) (monic : kernel.Monic) (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint point d i)) = 0) :
    kernel = cyclicKernel Point.xCoord point d :=
  checked_closure_identifies_kernel point d order Point.xCoord (abscissa_fibers a b)
    kernel monic degree closure

theorem checked_kernel_roots (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (d : Nat) (order : addOrderOf point = 2*d+1)
    (kernel : K[X]) (monic : kernel.Monic) (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint point d i)) = 0)
    (Q : (shortCurve a b).Point) (nonzero : Q ≠ 0) :
    kernel.eval (Point.xCoord Q) = 0 ↔ Q ∈ AddSubgroup.zmultiples point := by
  rw [checked_kernel_eq a b point d order kernel monic degree closure]
  exact cyclic_kernel_root_iff point d order Point.xCoord Point.xCoord_neg
    (abscissa_fibers a b) Q nonzero

theorem checked_kernel_subleading_sum (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (d : Nat) (positive : 0 < d)
    (order : addOrderOf point = 2*d+1)
    (kernel : K[X]) (monic : kernel.Monic) (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint point d i)) = 0) :
    -kernel.coeff (d-1) = ∑ i : Fin d, Point.xCoord (halfPoint point d i) := by
  rw [checked_kernel_eq a b point d order kernel monic degree closure]
  exact coordinate_sum_from_coefficient Point.xCoord point d positive

theorem checked_kernel_full_sum (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (d : Nat) (positive : 0 < d)
    (order : addOrderOf point = 2*d+1)
    (kernel : K[X]) (monic : kernel.Monic) (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint point d i)) = 0) :
    letI := cyclicFintype point d order
    (∑ Q : AddSubgroup.zmultiples point, Point.xCoord (Q : (shortCurve a b).Point)) =
      -2 * kernel.coeff (d-1) := by
  rw [checked_kernel_eq a b point d order kernel monic degree closure]
  exact all_points_sum_is_twice_coefficient point d order positive Point.xCoord
    Point.xCoord_zero Point.xCoord_neg

theorem root_supplies_exact_point [IsAlgClosed K] (a b : K)
    [(shortCurve a b).IsElliptic] (ell : Nat) (prime : Nat.Prime ell)
    (kernel : K[X]) (positive : 0 < kernel.natDegree)
    (annihilation : ∀ P : (shortCurve a b).Point, P ≠ 0 →
      kernel.eval (Point.xCoord P) = 0 → ell • P = 0) :
    ∃ P : (shortCurve a b).Point, P ≠ 0 ∧
      kernel.eval (Point.xCoord P) = 0 ∧ addOrderOf P = ell := by
  obtain ⟨x, root⟩ := IsAlgClosed.exists_root kernel
    (Polynomial.natDegree_pos_iff_degree_pos.mp positive).ne'
  obtain ⟨y, square⟩ := IsAlgClosed.exists_pow_nat_eq (x^3+a*x+b) (by decide : 0 < 2)
  have smooth : (shortCurve a b).Nonsingular x y := by
    apply (shortCurve a b).equation_iff_nonsingular.mp
    rw [(shortCurve a b).equation_iff]
    simpa [shortCurve] using square
  let P := Point.some x y smooth
  have nonzero : P ≠ 0 := by simp [P]
  have root' : kernel.eval (Point.xCoord P) = 0 := root
  exact ⟨P, nonzero, root', SchoofTraceCRT.prime_torsion_exact_order ell prime P nonzero
    (annihilation P nonzero root')⟩

theorem checked_factor_supplies_cyclic_kernel [IsAlgClosed K] (a b : K)
    [(shortCurve a b).IsElliptic] (d : Nat) (positive : 0 < d)
    (prime : Nat.Prime (2*d+1)) (kernel : K[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (annihilation : ∀ P : (shortCurve a b).Point, P ≠ 0 →
      kernel.eval (Point.xCoord P) = 0 → (2*d+1) • P = 0)
    (closure : ∀ P : (shortCurve a b).Point, P ≠ 0 →
      kernel.eval (Point.xCoord P) = 0 →
      ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint P d i)) = 0) :
    ∃ P : (shortCurve a b).Point, addOrderOf P = 2*d+1 ∧
      kernel = cyclicKernel Point.xCoord P d := by
  obtain ⟨P, nonzero, root, order⟩ := root_supplies_exact_point a b (2*d+1) prime kernel
    (by omega) annihilation
  exact ⟨P, order, checked_kernel_eq a b P d order kernel monic degree
    (closure P nonzero root)⟩

theorem cyclic_kernel_divides_psi {K : Type} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (d : Nat) (order : addOrderOf point = 2*d+1) :
    cyclicKernel Point.xCoord point d ∣
      (SchoofTorsionRing.shortCurve a b).preΨ ((2*d+1 : Nat) : Int) := by
  apply cyclic_kernel_divides_of_vanishing point d order Point.xCoord (abscissa_fibers a b)
  intro i
  have nonzero := half_point_nonzero point d order i
  have killed : (2*d+1) • halfPoint point d i = 0 := by
    rw [halfPoint, ← mul_nsmul, Nat.mul_comm, mul_nsmul, ← order, addOrderOf_nsmul_eq_zero]
    exact nsmul_zero _
  apply (SchoofDivisionRoots.odd_root_iff_torsion a b (2*d+1) (by omega)
    (Point.xCoord (halfPoint point d i)) (Point.yCoord (halfPoint point d i))
    (Point.nonsingular_coords nonzero)).mpr
  rwa [Point.some_coords nonzero]

theorem accepted_kernel_divides_psi {K : Type} [Field K] [DecidableEq K]
    [IsAlgClosed K] (a b : K)
    [(shortCurve a b).IsElliptic] (d : Nat) (positive : 0 < d)
    (prime : Nat.Prime (2*d+1)) (kernel : K[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (annihilation : ∀ P : (shortCurve a b).Point, P ≠ 0 →
      kernel.eval (Point.xCoord P) = 0 → (2*d+1) • P = 0)
    (closure : ∀ P : (shortCurve a b).Point, P ≠ 0 →
      kernel.eval (Point.xCoord P) = 0 →
      ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint P d i)) = 0) :
    kernel ∣ (SchoofTorsionRing.shortCurve a b).preΨ ((2*d+1 : Nat) : Int) := by
  obtain ⟨P, order, equal⟩ := checked_factor_supplies_cyclic_kernel a b d positive prime
    kernel monic degree annihilation closure
  rw [equal]
  exact cyclic_kernel_divides_psi a b P d order

theorem accepted_signed_trace (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (a b : Int) {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [CharP K p]
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (kernel : Polynomial (ZMod p)) (positive : 0 < kernel.natDegree)
    (eigenvalue : Int) (distinct : (p : ZMod ell) ≠ 0)
    (annihilation : ∀ P : (shortCurve (a : K) (b : K)).Point, P ≠ 0 →
      kernel.eval₂ (algebraMap (ZMod p) K) (Point.xCoord P) = 0 → ell • P = 0)
    (eigen : ∀ P : (shortCurve (a : K) (b : K)).Point, P ≠ 0 →
      kernel.eval₂ (algebraMap (ZMod p) K) (Point.xCoord P) = 0 →
      SchoofFrobeniusPoint.shortCurveFrobenius a b p P = eigenvalue • P) :
    (SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) =
      (eigenvalue : ZMod ell) + (p : ZMod ell) / (eigenvalue : ZMod ell) := by
  let _ := SchoofPrimeResidue.short_curve_isElliptic (K := K) p a b
  have mappedDegree : (kernel.map (algebraMap (ZMod p) K)).natDegree = kernel.natDegree :=
    Polynomial.natDegree_map_eq_of_injective (algebraMap (ZMod p) K).injective kernel
  obtain ⟨P, nonzero, root, order⟩ := root_supplies_exact_point (a : K) (b : K) ell
    (Fact.out : Nat.Prime ell) (kernel.map (algebraMap (ZMod p) K))
    (by rw [mappedDegree]; exact positive) (by
      simpa only [Polynomial.eval_map] using annihilation)
  have root' : kernel.eval₂ (algebraMap (ZMod p) K) (Point.xCoord P) = 0 := by
    simpa only [Polynomial.eval_map] using root
  exact SEAElkiesEigenvalue.short_curve_trace_from_signed_eigenvalue p ell a b P eigenvalue
    order (eigen P nonzero root') distinct

end Cryptopals.SEAElkiesKernelIdentification
