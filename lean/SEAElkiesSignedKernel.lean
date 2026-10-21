import SEAElkiesKernelIdentification

/-! Prime-field x-kernels are Frobenius-stable. A verified cyclic kernel
therefore has one signed eigenvalue, common to every nonzero kernel point.
Both coordinates, rather than the abscissa alone, determine this sign.
-/
namespace Cryptopals.SEAElkiesSignedKernel

open Polynomial WeierstrassCurve.Affine
open QuadraticTwistCount SEAElkiesCyclicKernel SEAElkiesKernelIdentification

theorem cyclic_eigenvalue_propagates {G : Type*} [AddCommGroup G]
    (map : G →+ G) (point : G) (scalar : Int) (eigen : map point = scalar • point)
    (Q : G) (member : Q ∈ AddSubgroup.zmultiples point) : map Q = scalar • Q := by
  obtain ⟨k, rfl⟩ := member
  rw [map_zsmul, eigen, smul_smul, smul_smul, Int.mul_comm]

theorem signed_eigenvalue_unique {G : Type*} [AddCommGroup G]
    (map : G →+ G) (point : G) (ell : Nat) (order : addOrderOf point = ell)
    (first second : Fin ell) (left : map point = first.val • point)
    (right : map point = second.val • point) : first = second := by
  apply Fin.ext
  apply nsmul_injOn_Iio_addOrderOf (x := point)
    (show first.val < addOrderOf point by rw [order]; exact first.isLt)
    (show second.val < addOrderOf point by rw [order]; exact second.isLt)
  exact left.symm.trans right

theorem prime_field_root_frobenius (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [Algebra (ZMod p) K] [CharP K p]
    (kernel : Polynomial (ZMod p)) (x : K)
    (root : kernel.eval₂ (algebraMap (ZMod p) K) x = 0) :
    kernel.eval₂ (algebraMap (ZMod p) K) (x^p) = 0 := by
  have fixed : (frobenius K p).comp (algebraMap (ZMod p) K) = algebraMap (ZMod p) K := by
    ext c
    rw [RingHom.comp_apply, ← RingHom.map_frobenius, ZMod.frobenius_zmod]
    rfl
  have mapped := congrArg (frobenius K p) root
  rw [Polynomial.hom_eval₂, fixed, map_zero] at mapped
  exact mapped

theorem short_curve_abscissa_frobenius (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    (point : (shortCurve (a : K) (b : K)).Point) :
    Point.xCoord (SchoofFrobeniusPoint.shortCurveFrobenius a b p point) =
      (Point.xCoord point)^p := by
  cases point with
  | zero => simp [← Point.zero_def, Nat.Prime.ne_zero (Fact.out : Nat.Prime p)]
  | some x y smooth =>
    obtain ⟨_, equal⟩ := SchoofFrobeniusPoint.shortCurveFrobenius_some a b p x y smooth
    rw [equal, Point.xCoord_some, Point.xCoord_some]

theorem prime_field_kernel_frobenius_stable (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [DecidableEq K] [Algebra (ZMod p) K] [CharP K p]
    (kernel : Polynomial (ZMod p)) (point : (shortCurve (a : K) (b : K)).Point)
    (root : kernel.eval₂ (algebraMap (ZMod p) K) (Point.xCoord point) = 0) :
    kernel.eval₂ (algebraMap (ZMod p) K)
      (Point.xCoord (SchoofFrobeniusPoint.shortCurveFrobenius a b p point)) = 0 := by
  rw [short_curve_abscissa_frobenius]
  exact prime_field_root_frobenius p kernel (Point.xCoord point) root

theorem checked_kernel_has_signed_eigenvalue (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [DecidableEq K] [Algebra (ZMod p) K] [CharP K p]
    [(shortCurve (a : K) (b : K)).IsElliptic]
    (point : (shortCurve (a : K) (b : K)).Point) (d : Nat) (positive : 0 < d)
    (order : addOrderOf point = 2*d+1) (kernel : Polynomial (ZMod p))
    (monic : (kernel.map (algebraMap (ZMod p) K)).Monic)
    (degree : (kernel.map (algebraMap (ZMod p) K)).natDegree = d)
    (closure : ∀ i : Fin d,
      kernel.eval₂ (algebraMap (ZMod p) K) (Point.xCoord (halfPoint point d i)) = 0) :
    ∃ scalar : Fin (2*d+1), 0 < scalar.val ∧
      SchoofFrobeniusPoint.shortCurveFrobenius a b p point = scalar.val • point ∧
      ∀ Q : (shortCurve (a : K) (b : K)).Point, Q ≠ 0 →
        kernel.eval₂ (algebraMap (ZMod p) K) (Point.xCoord Q) = 0 →
        SchoofFrobeniusPoint.shortCurveFrobenius a b p Q = (scalar.val : Int) • Q := by
  let map := SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
  have nonzero : point ≠ 0 := by
    intro zero
    rw [zero, addOrderOf_zero] at order
    omega
  have mapNonzero : map point ≠ 0 := by
    intro zero
    apply nonzero
    exact SchoofFrobeniusPoint.shortCurveFrobenius_injective a b p
      (zero.trans (map_zero map).symm)
  have roots (Q : (shortCurve (a : K) (b : K)).Point) (hn : Q ≠ 0) :
      kernel.eval₂ (algebraMap (ZMod p) K) (Point.xCoord Q) = 0 ↔
        Q ∈ AddSubgroup.zmultiples point := by
    simpa only [Polynomial.eval_map] using checked_kernel_roots (a : K) (b : K)
      point d order (kernel.map (algebraMap (ZMod p) K)) monic degree
      (by simpa only [Polynomial.eval_map] using closure) Q hn
  have root := (roots point nonzero).mpr (AddSubgroup.mem_zmultiples point)
  have stable := prime_field_kernel_frobenius_stable p a b kernel point root
  have member := (roots (map point) mapNonzero).mp stable
  have finiteOrder : IsOfFinAddOrder point := (addOrderOf_pos_iff).mp (by rw [order]; omega)
  obtain ⟨n, range, equal⟩ := Finset.mem_image.mp
    (finiteOrder.mem_zmultiples_iff_mem_range_addOrderOf.mp member)
  have bound : n < 2*d+1 := by simpa only [order] using Finset.mem_range.mp range
  have nPositive : 0 < n := by
    by_contra zero
    have : n = 0 := by omega
    subst n
    exact mapNonzero (by simpa using equal.symm)
  refine ⟨⟨n, bound⟩, nPositive, equal.symm, ?_⟩
  intro Q hn hroot
  exact cyclic_eigenvalue_propagates map point (n : Int)
    (by simpa only [natCast_zsmul] using equal.symm) Q ((roots Q hn).mp hroot)

theorem checked_half_scan_complete (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [DecidableEq K] [Algebra (ZMod p) K] [CharP K p]
    [(shortCurve (a : K) (b : K)).IsElliptic]
    (point : (shortCurve (a : K) (b : K)).Point) (d : Nat) (positive : 0 < d)
    (order : addOrderOf point = 2*d+1) (kernel : Polynomial (ZMod p))
    (monic : (kernel.map (algebraMap (ZMod p) K)).Monic)
    (degree : (kernel.map (algebraMap (ZMod p) K)).natDegree = d)
    (closure : ∀ i : Fin d,
      kernel.eval₂ (algebraMap (ZMod p) K) (Point.xCoord (halfPoint point d i)) = 0) :
    ∃ i : Fin d,
      SchoofFrobeniusPoint.shortCurveFrobenius a b p point = halfPoint point d i ∨
      SchoofFrobeniusPoint.shortCurveFrobenius a b p point = -halfPoint point d i := by
  obtain ⟨scalar, scalarPositive, equal, _⟩ := checked_kernel_has_signed_eigenvalue p a b
    point d positive order kernel monic degree closure
  apply (cyclic_nonzero_iff_half_sign point d order _).mp
  constructor
  · rw [equal]
    exact ⟨(scalar.val : Int), by
      change (scalar.val : Int) • point = scalar.val • point
      rw [natCast_zsmul]⟩
  · rw [equal]
    intro zero
    have divides := addOrderOf_dvd_iff_nsmul_eq_zero.mpr zero
    rw [order] at divides
    have := Nat.le_of_dvd scalarPositive divides
    have := scalar.isLt
    omega

theorem accepted_kernel_signed_trace_exists (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [CharP K p]
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (d : Nat) (positive : 0 < d) [Fact (Nat.Prime (2*d+1))]
    (distinct : (p : ZMod (2*d+1)) ≠ 0)
    (kernel : Polynomial (ZMod p)) (monic : kernel.Monic) (degree : kernel.natDegree = d)
    (annihilation : ∀ P : (shortCurve (a : K) (b : K)).Point, P ≠ 0 →
      kernel.eval₂ (algebraMap (ZMod p) K) (Point.xCoord P) = 0 → (2*d+1) • P = 0)
    (closure : ∀ P : (shortCurve (a : K) (b : K)).Point, P ≠ 0 →
      kernel.eval₂ (algebraMap (ZMod p) K) (Point.xCoord P) = 0 →
      ∀ i : Fin d,
        kernel.eval₂ (algebraMap (ZMod p) K) (Point.xCoord (halfPoint P d i)) = 0) :
    ∃ scalar : Fin (2*d+1), 0 < scalar.val ∧
      (SchoofGeneralFrobenius.actualTrace p a b : ZMod (2*d+1)) =
        (scalar.val : ZMod (2*d+1)) + (p : ZMod (2*d+1)) / (scalar.val : ZMod (2*d+1)) := by
  let _ := SchoofPrimeResidue.short_curve_isElliptic (K := K) p a b
  have mappedDegree : (kernel.map (algebraMap (ZMod p) K)).natDegree = d := by
    rw [Polynomial.natDegree_map_eq_of_injective (algebraMap (ZMod p) K).injective, degree]
  obtain ⟨P, nonzero, root, order⟩ := root_supplies_exact_point (a : K) (b : K) (2*d+1)
    (Fact.out : Nat.Prime (2*d+1)) (kernel.map (algebraMap (ZMod p) K))
    (by rw [mappedDegree]; exact positive) (by
      simpa only [Polynomial.eval_map] using annihilation)
  have root' : kernel.eval₂ (algebraMap (ZMod p) K) (Point.xCoord P) = 0 := by
    simpa only [Polynomial.eval_map] using root
  obtain ⟨scalar, scalarPositive, eigen, _⟩ := checked_kernel_has_signed_eigenvalue p a b P d
    positive order kernel (monic.map _) mappedDegree (closure P nonzero root')
  refine ⟨scalar, scalarPositive, ?_⟩
  simpa only [Int.cast_natCast] using
    SEAElkiesEigenvalue.short_curve_trace_from_signed_eigenvalue p (2*d+1) a b P
      (scalar.val : Int) order (by simpa only [natCast_zsmul] using eigen) distinct

end Cryptopals.SEAElkiesSignedKernel
