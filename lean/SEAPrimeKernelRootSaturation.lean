import SEAPrimeAllKernelEtaNorm

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! A sufficient, finite-field route to the arbitrary-prime eta norm.
Once every distinct cyclic-kernel eta value is a root of the specialized
monic fiber, degree saturation identifies the fiber with the full norm. -/
namespace Cryptopals.SEAPrimeKernelRootSaturation

open Polynomial SEAPrimeCyclicKernelExhaustive SEAPrimeAllKernelEtaNorm

theorem monic_eq_product_of_distinct_roots
    {K I : Type*} [Field K] [Fintype I]
    (eta : I → K) (injective : Function.Injective eta)
    (fiber : K[X]) (monic : fiber.Monic)
    (degreeBound : fiber.natDegree ≤ Fintype.card I)
    (root : ∀ i : I, fiber.IsRoot (eta i)) :
    fiber = ∏ i : I, (X - C (eta i)) := by
  classical
  have divide : (∏ i : I, (X - C (eta i))) ∣ fiber := by
    apply Finset.prod_dvd_of_coprime
    · intro i _ j _ different
      exact pairwise_coprime_X_sub_C injective different
    · intro i _
      exact dvd_iff_isRoot.mpr (root i)
  have normMonic : (∏ i : I, (X - C (eta i))).Monic :=
    monic_prod_X_sub_C eta Finset.univ
  exact (eq_of_monic_of_dvd_of_natDegree_le normMonic monic
    divide (by simpa using degreeBound))

/-- Distinct root saturation also proves that the whole fiber is
separable; this is the mathematical content of the host's gcd check. -/
theorem separable_of_distinct_roots
    {K I : Type*} [Field K] [Fintype I]
    (eta : I → K) (injective : Function.Injective eta)
    (fiber : K[X]) (monic : fiber.Monic)
    (degreeBound : fiber.natDegree ≤ Fintype.card I)
    (root : ∀ i : I, fiber.IsRoot (eta i)) :
    fiber.Separable := by
  classical
  rw [monic_eq_product_of_distinct_roots eta injective fiber
    monic degreeBound root]
  exact (separable_prod_X_sub_C_iff).2 injective

set_option linter.style.haveILetI false in
theorem kernel_norm_of_distinct_roots
    {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    {K : Type*} [Field K]
    (etaKernel : AddSubgroup G → K)
    (fiber : K[X]) (monic : fiber.Monic)
    (degreeBound : fiber.natDegree ≤ ell + 1)
    (distinct : ∀ H J : OrderEllSubgroups G ell,
      etaKernel H.1 = etaKernel J.1 → H = J)
    (root : ∀ H : OrderEllSubgroups G ell,
      fiber.IsRoot (etaKernel H.1)) :
    fiber = kernelNorm ell coordinates etaKernel := by
  letI : Fintype (OrderEllSubgroups G ell) :=
    orderEllFintype ell coordinates
  have card : Fintype.card (OrderEllSubgroups G ell) = ell + 1 := by
    rw [Fintype.card_congr (projectiveKernelEquiv ell coordinates).symm]
    simp
  have norm := monic_eq_product_of_distinct_roots
    (fun H : OrderEllSubgroups G ell => etaKernel H.1)
    (by intro H J equal; exact distinct H J equal)
    fiber monic (card ▸ degreeBound) root
  simpa only [kernelNorm] using norm

/-- All distinct cyclic-kernel roots saturate the fiber, so the fiber
cannot acquire a repeated root over the geometric coefficient field. -/
theorem kernel_fiber_separable_of_distinct_roots
    {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    {K : Type*} [Field K]
    (etaKernel : AddSubgroup G → K)
    (fiber : K[X]) (monic : fiber.Monic)
    (degreeBound : fiber.natDegree ≤ ell + 1)
    (distinct : ∀ H J : OrderEllSubgroups G ell,
      etaKernel H.1 = etaKernel J.1 → H = J)
    (root : ∀ H : OrderEllSubgroups G ell,
      fiber.IsRoot (etaKernel H.1)) :
    fiber.Separable := by
  letI : Fintype (OrderEllSubgroups G ell) :=
    orderEllFintype ell coordinates
  have card : Fintype.card (OrderEllSubgroups G ell) = ell + 1 := by
    rw [Fintype.card_congr (projectiveKernelEquiv ell coordinates).symm]
    simp
  exact separable_of_distinct_roots
    (fun H : OrderEllSubgroups G ell => etaKernel H.1)
    (by intro H J equal; exact distinct H J equal)
    fiber monic (card ▸ degreeBound) root

end Cryptopals.SEAPrimeKernelRootSaturation
