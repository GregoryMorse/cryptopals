import SchoofTorsionFibers
import Mathlib.Algebra.Polynomial.Div
import Mathlib.Algebra.Polynomial.RingDivision
import Mathlib.RingTheory.Polynomial.Vieta
import Mathlib.GroupTheory.OrderOfElement
import Mathlib.Data.Fin.Rev
import Mathlib.Tactic

/-! A checked degree-(ell-1)/2 factor is the complete cyclic x-kernel.
The half multiples have distinct abscissas, and every nonzero cyclic point
is one of them or its negative. This makes scalar closure plus the monic
degree check a kernel-identification certificate, rather than just a way
to obtain some torsion point. No modular equation is postulated here.
-/
namespace Cryptopals.SEAElkiesCyclicKernel

open Finset Polynomial

def halfPoint {G : Type*} [AddMonoid G] (point : G) (d : Nat) (i : Fin d) : G :=
  (i.val+1) • point

theorem half_point_nonzero {G : Type*} [AddGroup G] (point : G) (d : Nat)
    (order : addOrderOf point = 2*d+1) (i : Fin d) : halfPoint point d i ≠ 0 := by
  intro zero
  have divides : 2*d+1 ∣ i.val+1 := by
    rw [← order, addOrderOf_dvd_iff_nsmul_eq_zero]
    exact zero
  have := Nat.le_of_dvd (show 0 < i.val+1 by omega) divides
  have := i.isLt
  omega

theorem half_point_ne_negative {G : Type*} [AddCommGroup G] (point : G) (d : Nat)
    (order : addOrderOf point = 2*d+1) (i j : Fin d) :
    halfPoint point d i ≠ -halfPoint point d j := by
  intro opposite
  have killed : (i.val+1+(j.val+1)) • point = 0 := by
    rw [add_nsmul]
    change halfPoint point d i + halfPoint point d j = 0
    rw [opposite, neg_add_cancel]
  have divides : 2*d+1 ∣ i.val+1+(j.val+1) := by
    rw [← order, addOrderOf_dvd_iff_nsmul_eq_zero]
    exact killed
  have := Nat.le_of_dvd (show 0 < i.val+1+(j.val+1) by omega) divides
  have := i.isLt
  have := j.isLt
  omega

theorem half_points_injective {G : Type*} [AddGroup G] (point : G) (d : Nat)
    (order : addOrderOf point = 2*d+1) : Function.Injective (halfPoint point d) := by
  intro i j equal
  have first : i.val+1 < addOrderOf point := by rw [order]; have := i.isLt; omega
  have second : j.val+1 < addOrderOf point := by rw [order]; have := j.isLt; omega
  have indices := nsmul_injOn_Iio_addOrderOf (x := point) first second equal
  apply Fin.ext
  omega

theorem half_abscissas_injective {G A : Type*} [AddCommGroup G]
    (point : G) (d : Nat) (order : addOrderOf point = 2*d+1) (abscissa : G → A)
    (fibers : ∀ P Q : G, P ≠ 0 → Q ≠ 0 → abscissa P = abscissa Q → P = Q ∨ P = -Q) :
    Function.Injective (fun i : Fin d => abscissa (halfPoint point d i)) := by
  intro i j equal
  rcases fibers _ _ (half_point_nonzero point d order i)
      (half_point_nonzero point d order j) equal with same | opposite
  · exact half_points_injective point d order same
  · exact False.elim (half_point_ne_negative point d order i j opposite)

theorem complementary_multiples {G : Type*} [AddCommGroup G]
    (point : G) (ell n m : Nat) (order : addOrderOf point = ell) (complement : n+m = ell) :
    n • point = -(m • point) := by
  apply (eq_neg_iff_add_eq_zero).mpr
  rw [← add_nsmul, complement, ← order, addOrderOf_nsmul_eq_zero]

theorem cyclic_nonzero_iff_half_sign {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (d : Nat) (order : addOrderOf point = 2*d+1) (Q : G) :
    Q ∈ AddSubgroup.zmultiples point ∧ Q ≠ 0 ↔
      ∃ i : Fin d, Q = halfPoint point d i ∨ Q = -halfPoint point d i := by
  constructor
  · rintro ⟨member, nonzero⟩
    have finiteOrder : IsOfFinAddOrder point := (addOrderOf_pos_iff).mp (by rw [order]; omega)
    obtain ⟨n, range, representation⟩ := Finset.mem_image.mp
      (finiteOrder.mem_zmultiples_iff_mem_range_addOrderOf.mp member)
    have upper : n < 2*d+1 := by simpa [order] using Finset.mem_range.mp range
    have positive : 0 < n := by
      by_contra zero
      have : n = 0 := by omega
      subst n
      apply nonzero
      simpa only [zero_nsmul] using representation.symm
    by_cases low : n ≤ d
    · refine ⟨⟨n-1, by omega⟩, Or.inl ?_⟩
      simpa [halfPoint, show n-1+1 = n by omega] using representation.symm
    · refine ⟨⟨2*d-n, by omega⟩, Or.inr ?_⟩
      rw [← representation]
      exact complementary_multiples point (2*d+1) n (2*d-n+1) order (by omega)
  · rintro ⟨i, same | opposite⟩
    · subst Q
      exact ⟨⟨((i.val+1 : Nat) : Int), by
          change ((i.val+1 : Nat) : Int) • point = (i.val+1) • point
          rw [natCast_zsmul]⟩,
        half_point_nonzero point d order i⟩
    · subst Q
      exact ⟨AddSubgroup.neg_mem _ ⟨((i.val+1 : Nat) : Int), by
          change ((i.val+1 : Nat) : Int) • point = (i.val+1) • point
          rw [natCast_zsmul]⟩,
        neg_ne_zero.mpr (half_point_nonzero point d order i)⟩

noncomputable def cyclicKernel {G K : Type*} [AddMonoid G] [CommRing K]
    (abscissa : G → K) (point : G) (d : Nat) : K[X] :=
  ∏ i : Fin d, (X-C (abscissa (halfPoint point d i)))

theorem cyclic_kernel_monic {G K : Type*} [AddMonoid G] [CommRing K]
    (abscissa : G → K) (point : G) (d : Nat) : (cyclicKernel abscissa point d).Monic := by
  classical
  exact Polynomial.monic_prod_X_sub_C _ _

theorem cyclic_kernel_degree {G K : Type*} [AddMonoid G] [CommRing K] [Nontrivial K]
    (abscissa : G → K) (point : G) (d : Nat) : (cyclicKernel abscissa point d).natDegree = d := by
  classical
  simp [cyclicKernel]

theorem checked_closure_identifies_kernel {G K : Type*} [AddCommGroup G] [Field K]
    (point : G) (d : Nat) (order : addOrderOf point = 2*d+1) (abscissa : G → K)
    (fibers : ∀ P Q : G, P ≠ 0 → Q ≠ 0 → abscissa P = abscissa Q → P = Q ∨ P = -Q)
    (kernel : K[X]) (monic : kernel.Monic) (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d, kernel.eval (abscissa (halfPoint point d i)) = 0) :
    kernel = cyclicKernel abscissa point d := by
  classical
  apply Polynomial.eq_of_monic_of_dvd_of_natDegree_le
    (cyclic_kernel_monic abscissa point d) monic
  · apply Finset.prod_dvd_of_coprime
    · intro i _ j _ different
      exact Polynomial.pairwise_coprime_X_sub_C
        (half_abscissas_injective point d order abscissa fibers) different
    · intro i _
      exact Polynomial.dvd_iff_isRoot.mpr (closure i)
  · rw [degree, cyclic_kernel_degree]

theorem cyclic_kernel_root_iff {G K : Type*} [AddCommGroup G] [DecidableEq G] [Field K]
    (point : G) (d : Nat) (order : addOrderOf point = 2*d+1) (abscissa : G → K)
    (oppositeX : ∀ P, abscissa (-P) = abscissa P)
    (fibers : ∀ P Q : G, P ≠ 0 → Q ≠ 0 → abscissa P = abscissa Q → P = Q ∨ P = -Q)
    (Q : G) (nonzero : Q ≠ 0) :
    (cyclicKernel abscissa point d).eval (abscissa Q) = 0 ↔ Q ∈ AddSubgroup.zmultiples point := by
  classical
  simp only [cyclicKernel, Polynomial.eval_prod, Polynomial.eval_sub, Polynomial.eval_X,
    Polynomial.eval_C, Finset.prod_eq_zero_iff, sub_eq_zero, Finset.mem_univ, true_and]
  constructor
  · rintro ⟨i, equal⟩
    rcases fibers Q _ nonzero (half_point_nonzero point d order i) equal with same | opposite
    · exact ((cyclic_nonzero_iff_half_sign point d order Q).mpr ⟨i, Or.inl same⟩).1
    · exact ((cyclic_nonzero_iff_half_sign point d order Q).mpr ⟨i, Or.inr opposite⟩).1
  · intro member
    obtain ⟨i, same | opposite⟩ := (cyclic_nonzero_iff_half_sign point d order Q).mp ⟨member,nonzero⟩
    · exact ⟨i, congrArg abscissa same⟩
    · exact ⟨i, by rw [opposite, oppositeX]⟩

theorem coordinate_sum_from_coefficient {G K : Type*} [AddMonoid G] [CommRing K]
    (abscissa : G → K) (point : G) (d : Nat) (positive : 0 < d) :
    -(cyclicKernel abscissa point d).coeff (d-1) =
      ∑ i : Fin d, abscissa (halfPoint point d i) := by
  classical
  have coefficient := Polynomial.prod_X_sub_C_coeff_card_pred
    (Finset.univ : Finset (Fin d)) (fun i => abscissa (halfPoint point d i)) (by simpa)
  simpa [cyclicKernel] using congrArg Neg.neg coefficient

theorem sum_cyclic_representatives {G K : Type*} [AddCommGroup G] [CommRing K]
    (point : G) (d : Nat) (order : addOrderOf point = 2*d+1) (abscissa : G → K)
    (zeroX : abscissa 0 = 0) (oppositeX : ∀ P, abscissa (-P) = abscissa P) :
    (∑ n : Fin (2*d+1), abscissa (n.val • point)) =
      2 * ∑ i : Fin d, abscissa (halfPoint point d i) := by
  classical
  rw [Fin.sum_univ_succ]
  simp only [Fin.val_zero, zero_nsmul, zeroX, zero_add, Fin.val_succ]
  have splitSum := Fin.sum_univ_add
    (fun n : Fin (d+d) => abscissa ((n.val+1) • point))
  have split : (∑ n : Fin (2*d), abscissa ((n.val+1) • point)) =
      (∑ i : Fin d, abscissa (halfPoint point d i)) +
        ∑ j : Fin d, abscissa ((d+j.val+1) • point) := by
    rw [show 2*d = d+d by omega]
    simpa [halfPoint, Nat.add_comm] using splitSum
  rw [split]
  have reverseSum : (∑ j : Fin d, abscissa ((d+j.val+1) • point)) =
      ∑ i : Fin d, abscissa (halfPoint point d i) := by
    calc
      _ = ∑ j : Fin d, abscissa (halfPoint point d j.rev) := by
        apply Finset.sum_congr rfl
        intro j _
        rw [complementary_multiples point (2*d+1) (d+j.val+1) (j.rev.val+1) order
          (by simp only [Fin.val_rev]; have := j.isLt; omega), oppositeX]
        rfl
      _ = _ := Equiv.sum_comp Fin.revPerm (fun i : Fin d => abscissa (halfPoint point d i))
  rw [reverseSum, two_mul]

@[instance_reducible] noncomputable def cyclicFintype {G : Type*} [AddGroup G] (point : G) (d : Nat)
    (order : addOrderOf point = 2*d+1) : Fintype (AddSubgroup.zmultiples point) :=
  Fintype.ofEquiv (Fin (addOrderOf point))
    (finEquivZMultiples ((addOrderOf_pos_iff).mp (by rw [order]; omega)))

theorem cyclic_subgroup_coordinate_sum {G K : Type*} [AddCommGroup G] [CommRing K]
    (point : G) (d : Nat) (order : addOrderOf point = 2*d+1) (abscissa : G → K)
    (zeroX : abscissa 0 = 0) (oppositeX : ∀ P, abscissa (-P) = abscissa P) :
    letI := cyclicFintype point d order
    (∑ Q : AddSubgroup.zmultiples point, abscissa (Q : G)) =
      2 * ∑ i : Fin d, abscissa (halfPoint point d i) := by
  let _ := cyclicFintype point d order
  have finiteOrder : IsOfFinAddOrder point := (addOrderOf_pos_iff).mp (by rw [order]; omega)
  have enumeration : (∑ n : Fin (addOrderOf point), abscissa (n.val • point)) =
      ∑ Q : AddSubgroup.zmultiples point, abscissa (Q : G) := by
    simpa only [finEquivZMultiples_apply] using
      Equiv.sum_comp (finEquivZMultiples finiteOrder) (fun Q => abscissa (Q : G))
  rw [← enumeration, Fin.sum_univ_eq_sum_range (fun n => abscissa (n • point)), order]
  have paired := sum_cyclic_representatives point d order abscissa zeroX oppositeX
  rwa [Fin.sum_univ_eq_sum_range (fun n => abscissa (n • point))] at paired

theorem all_points_sum_is_twice_coefficient {G K : Type*} [AddCommGroup G] [CommRing K]
    (point : G) (d : Nat) (order : addOrderOf point = 2*d+1) (positive : 0 < d)
    (abscissa : G → K) (zeroX : abscissa 0 = 0) (oppositeX : ∀ P, abscissa (-P) = abscissa P) :
    letI := cyclicFintype point d order
    (∑ Q : AddSubgroup.zmultiples point, abscissa (Q : G)) =
      -2 * (cyclicKernel abscissa point d).coeff (d-1) := by
  rw [cyclic_subgroup_coordinate_sum point d order abscissa zeroX oppositeX,
    ← coordinate_sum_from_coefficient abscissa point d positive]
  ring

theorem transport_cyclic_membership {G H : Type*} [AddGroup G] [AddGroup H]
    (equiv : G ≃+ H) (point Q : G) :
    equiv Q ∈ AddSubgroup.zmultiples (equiv point) ↔ Q ∈ AddSubgroup.zmultiples point := by
  constructor
  · rintro ⟨k, equal⟩
    exact ⟨k, equiv.injective (by simpa using equal)⟩
  · rintro ⟨k, equal⟩
    exact ⟨k, by simpa using congrArg equiv equal⟩

theorem transport_cyclic_kernel {G H K : Type*} [AddMonoid G] [AddMonoid H] [CommRing K]
    (equiv : G ≃+ H) (firstX : G → K) (secondX : H → K)
    (compatible : ∀ Q, secondX (equiv Q) = firstX Q) (point : G) (d : Nat) :
    cyclicKernel secondX (equiv point) d = cyclicKernel firstX point d := by
  simp only [cyclicKernel, halfPoint, ← map_nsmul equiv, compatible]

theorem cyclic_kernel_divides_of_vanishing {G K : Type*} [AddCommGroup G] [Field K]
    (point : G) (d : Nat) (order : addOrderOf point = 2*d+1) (abscissa : G → K)
    (fibers : ∀ P Q : G, P ≠ 0 → Q ≠ 0 → abscissa P = abscissa Q → P = Q ∨ P = -Q)
    (polynomial : K[X])
    (vanishes : ∀ i : Fin d, polynomial.eval (abscissa (halfPoint point d i)) = 0) :
    cyclicKernel abscissa point d ∣ polynomial := by
  classical
  apply Finset.prod_dvd_of_coprime
  · intro i _ j _ different
    exact Polynomial.pairwise_coprime_X_sub_C
      (half_abscissas_injective point d order abscissa fibers) different
  · intro i _
    exact Polynomial.dvd_iff_isRoot.mpr (vanishes i)

end Cryptopals.SEAElkiesCyclicKernel
