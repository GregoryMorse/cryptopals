import SEAElkiesSelectedRoot
import Mathlib.AlgebraicGeometry.EllipticCurve.DivisionPolynomial.Degree

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! Distinct prime cyclic subgroups have coprime x-kernels. The product
over the ell+1 actual subgroups is precisely the monic odd division
polynomial, including its leading-coefficient normalization. This is the
kernel-product identity needed for eta-root/kernel saturation. -/
namespace Cryptopals.SEACyclicKernelProduct59

open Polynomial SEAElkiesCyclicKernel WeierstrassCurve.Affine

set_option linter.style.haveILetI false in
theorem prime_member_generates {G : Type*} [AddCommGroup G]
    (ell : Nat) (prime : Nat.Prime ell) (P Q : G)
    (order : addOrderOf P = ell) (member : Q ∈ AddSubgroup.zmultiples P) (nonzero : Q ≠ 0) :
    AddSubgroup.zmultiples Q = AddSubgroup.zmultiples P := by
  have orderQ := SEAElkiesSelectedRoot.prime_order_subgroup_member ell prime P Q order member nonzero
  haveI : Finite (AddSubgroup.zmultiples P) := Nat.finite_of_card_ne_zero
    (by rw [Nat.card_zmultiples,order]; exact prime.ne_zero)
  apply AddSubgroup.eq_of_le_of_card_ge (AddSubgroup.zmultiples_le.mpr member)
  rw [Nat.card_zmultiples,Nat.card_zmultiples,order,orderQ]

theorem distinct_cyclic_kernels_coprime
    {G K : Type*} [AddCommGroup G] [DecidableEq G] [Field K]
    (x : G → K)
    (fibers : ∀ Q R, Q ≠ 0 → R ≠ 0 → x Q = x R → Q = R ∨ Q = -R)
    (P Q : G) (d : Nat) (prime : Nat.Prime (2*d+1))
    (orderP : addOrderOf P = 2*d+1) (orderQ : addOrderOf Q = 2*d+1)
    (different : AddSubgroup.zmultiples P ≠ AddSubgroup.zmultiples Q) :
    IsCoprime (cyclicKernel x P d) (cyclicKernel x Q d) := by
  classical
  apply IsCoprime.prod_left
  intro i _
  apply IsCoprime.prod_right
  intro j _
  apply Polynomial.pairwise_coprime_X_sub_C (s := id) Function.injective_id
  intro same
  have firstMember : halfPoint P d i ∈ AddSubgroup.zmultiples P :=
    AddSubgroup.nsmul_mem _ (AddSubgroup.mem_zmultiples P) (i.val+1)
  have secondMember : halfPoint P d i ∈ AddSubgroup.zmultiples Q := by
    have base : halfPoint Q d j ∈ AddSubgroup.zmultiples Q :=
      AddSubgroup.nsmul_mem _ (AddSubgroup.mem_zmultiples Q) (j.val+1)
    rcases fibers _ _ (half_point_nonzero P d orderP i) (half_point_nonzero Q d orderQ j) same with equal | opposite
    · rwa [equal]
    · rw [opposite]
      exact AddSubgroup.neg_mem _ base
  have first := prime_member_generates (2*d+1) prime P (halfPoint P d i) orderP firstMember
    (half_point_nonzero P d orderP i)
  have second := prime_member_generates (2*d+1) prime Q (halfPoint P d i) orderQ secondMember
    (half_point_nonzero P d orderP i)
  exact different (first.symm.trans second)

theorem all_cyclic_kernel_product
    {K I : Type} [Field K] [DecidableEq K] [Fintype I]
    (a b : K) [(QuadraticTwistCount.shortCurve a b).IsElliptic]
    (d : Nat) (prime : Nat.Prime (2*d+1)) (auxiliaryNZ : (2*d+1 : K) ≠ 0)
    (generators : I → (QuadraticTwistCount.shortCurve a b).Point)
    (orders : ∀ i, addOrderOf (generators i) = 2*d+1)
    (distinct : Function.Injective (fun i => AddSubgroup.zmultiples (generators i)))
    (card : Fintype.card I = 2*d+2) :
    (SchoofTorsionRing.shortCurve a b).preΨ ((2*d+1 : Nat) : Int) =
      Polynomial.C (2*d+1 : K) * ∏ i : I, cyclicKernel Point.xCoord (generators i) d := by
  classical
  let W := SchoofTorsionRing.shortCurve a b
  let psi := W.preΨ ((2*d+1 : Nat) : Int)
  let product := ∏ i : I, cyclicKernel Point.xCoord (generators i) d
  have nonzeroCast : (((2*d+1 : Nat) : Int) : K) ≠ 0 := by exact_mod_cast auxiliaryNZ
  have odd : ¬ Even ((2*d+1 : Nat) : Int) := by rintro ⟨n,equal⟩; omega
  have leading : psi.leadingCoeff = (2*d+1 : K) := by
    change (W.preΨ ((2*d+1 : Nat) : Int)).leadingCoeff = _
    rw [W.leadingCoeff_preΨ nonzeroCast,ite_eq_right odd]
    push_cast
    rfl
  have monic : (psi * C (2*d+1 : K)⁻¹).Monic :=
    monic_mul_C_of_leadingCoeff_mul_eq_one (by rw [leading]; exact mul_inv_cancel₀ auxiliaryNZ)
  have productMonic : product.Monic :=
    Polynomial.monic_prod_of_monic _ _ (fun i _ => cyclic_kernel_monic Point.xCoord (generators i) d)
  have divides : product ∣ psi := by
    apply Finset.prod_dvd_of_coprime
    · intro i _ j _ different
      exact distinct_cyclic_kernels_coprime Point.xCoord
        (SEAElkiesKernelIdentification.abscissa_fibers a b) (generators i) (generators j) d prime
        (orders i) (orders j) (fun equal => different (distinct equal))
    · intro i _
      exact SEAElkiesKernelIdentification.cyclic_kernel_divides_psi a b (generators i) d (orders i)
  have productDegree : product.natDegree = (2*d+2)*d := by
    dsimp only [product]
    rw [Polynomial.natDegree_prod _ _ (fun i _ => (cyclic_kernel_monic Point.xCoord (generators i) d).ne_zero)]
    simp only [cyclic_kernel_degree,Finset.sum_const,Finset.card_univ,smul_eq_mul,card]
  have psiDegree : psi.natDegree = (2*d+2)*d := by
    dsimp only [psi]
    rw [W.natDegree_preΨ nonzeroCast]
    simp only [Int.natAbs_natCast,odd,ite_false]
    have expanded : (2*d+1)^2 = 2*((2*d+2)*d)+1 := by ring
    have square : (2*d+1)^2-1 = 2*((2*d+2)*d) := by omega
    rw [square,Nat.mul_div_right]
    decide
  have equal : psi*C (2*d+1 : K)⁻¹ = product :=
    Polynomial.eq_of_monic_of_dvd_of_natDegree_le productMonic monic
      (dvd_mul_of_dvd_left divides _)
      (by rw [Polynomial.natDegree_mul_C (inv_ne_zero auxiliaryNZ),psiDegree,productDegree])
  calc
    psi = (psi*C (2*d+1 : K)⁻¹)*C (2*d+1 : K) := by
      rw [mul_assoc,← Polynomial.C_mul,inv_mul_cancel₀ auxiliaryNZ,Polynomial.C_1,mul_one]
    _ = C (2*d+1 : K)*product := by rw [equal,mul_comm]

end Cryptopals.SEACyclicKernelProduct59
