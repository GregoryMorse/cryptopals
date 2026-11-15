import FrobeniusFactorCount
import Mathlib.FieldTheory.IsAlgClosed.Basic
import Mathlib.Algebra.Squarefree.Basic

set_option autoImplicit false

/-! Supply the factorization premises from the canonical complete factor
multiset, and construct a genuine root-set equivalence from a split norm. -/
namespace Cryptopals.NormalizedFactorCycleCount

open Polynomial UniqueFactorizationMonoid Function

theorem normalized_factor_count {F K : Type*} [Field F] [Finite F] [DecidableEq F]
    [Field K] [DecidableEq K] [Algebra F K] [IsAlgClosed K]
    (fiber : F[X]) (monic : fiber.Monic) (separable : fiber.Separable) :
    letI := (fiber.rootSet_finite K).fintype
    (normalizedFactors fiber).card =
      ProjectiveCycleParity.cycleCount (FrobeniusFactorCount.rootPermutation (K := K) fiber) := by
  classical
  let := (fiber.rootSet_finite K).fintype
  have nodup := (squarefree_iff_nodup_normalizedFactors monic.ne_zero).mp separable.squarefree
  let factors := (normalizedFactors fiber).toFinset
  have complete : fiber = ∏ f ∈ factors, f := by
    change fiber = ((normalizedFactors fiber).dedup.map id).prod
    rw [Multiset.map_id]
    rw [nodup.dedup]
    simpa only [monic.leadingCoeff, C_1, one_mul] using
      (leadingCoeff_mul_prod_normalizedFactors fiber).symm
  have irreducible : ∀ f ∈ factors, Irreducible f := by
    intro f member
    exact irreducible_of_normalized_factor f (Multiset.mem_toFinset.mp member)
  have coprime : (factors : Set F[X]).Pairwise IsCoprime := by
    intro f memberF g memberG different
    apply (irreducible f memberF).coprime_iff_not_dvd.mpr
    intro divides
    exact different (normalizedFactors_eq_of_dvd fiber f (Multiset.mem_toFinset.mp memberF)
      g (Multiset.mem_toFinset.mp memberG) divides)
  have split : ∀ f ∈ factors, ∃ x : K, aeval x f = 0 := by
    intro f member
    exact IsAlgClosed.exists_aeval_eq_zero K f (ne_of_gt (irreducible f member).degree_pos)
  have counted := FrobeniusFactorCount.factor_count fiber factors complete irreducible coprime split
  simpa only [factors, Multiset.toFinset_card_of_nodup nodup] using counted

theorem norm_root_equivalence {F K I : Type*} [Field F] [Field K] [Algebra F K]
    [Fintype I] (fiber : F[X]) (monic : fiber.Monic) (eta : I → K)
    (injective : Injective eta)
    (norm : fiber.map (algebraMap F K) = ∏ i : I, (X-C (eta i))) :
    ∃ e : fiber.rootSet K ≃ I, ∀ x, eta (e x) = x.val := by
  classical
  have roots : ∀ i, aeval (eta i) fiber = 0 := by
    intro i
    rw [← eval_map_algebraMap, norm, eval_prod]
    apply Finset.prod_eq_zero (Finset.mem_univ i)
    simp
  let toRoot : I → fiber.rootSet K := fun i =>
    ⟨eta i, (mem_rootSet_of_ne monic.ne_zero).mpr (roots i)⟩
  have bijective : Bijective toRoot := by
    constructor
    · intro i j same
      exact injective (congrArg Subtype.val same)
    · intro x
      have vanishes := aeval_eq_zero_of_mem_rootSet x.property
      rw [← eval_map_algebraMap, norm, eval_prod, Finset.prod_eq_zero_iff] at vanishes
      obtain ⟨i, _, zero⟩ := vanishes
      have same : x.val = eta i := by simpa only [eval_sub, eval_X, eval_C, sub_eq_zero] using zero
      exact ⟨i, Subtype.ext same.symm⟩
  let e := (Equiv.ofBijective toRoot bijective).symm
  exact ⟨e, fun x => congrArg Subtype.val ((Equiv.ofBijective toRoot bijective).apply_symm_apply x)⟩

end Cryptopals.NormalizedFactorCycleCount
