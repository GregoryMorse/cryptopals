import IrreducibleFrobeniusOrbit
import PermutationOrbitCount

set_option autoImplicit false

/-! Complete pairwise-coprime irreducible factors are precisely the cycles
of the actual root Frobenius permutation, including the linear factors. -/
namespace Cryptopals.FrobeniusFactorCount

open Polynomial Function Equiv

theorem frobenius_injective {F K : Type*} [Field F] [Finite F] [Field K] [Algebra F K] :
    Injective (fun x : K => x ^ Nat.card F) := by
  let := Fintype.ofFinite F
  intro x y same
  apply (FiniteField.frobeniusAlgHom F K).injective
  change x ^ Fintype.card F = y ^ Fintype.card F
  simpa only [Nat.card_eq_fintype_card] using same

noncomputable def rootPermutation {F K : Type*} [Field F] [Finite F] [DecidableEq F]
    [Field K] [Algebra F K] (fiber : F[X]) : Perm (fiber.rootSet K) := by
  classical
  let := (fiber.rootSet_finite K).to_subtype
  let step : fiber.rootSet K → fiber.rootSet K := fun x =>
    ⟨x.val ^ Nat.card F, mem_rootSet.mpr ⟨(mem_rootSet.mp x.property).1,
      IrreducibleFrobeniusOrbit.iterate_preserves_root fiber x.val
        (aeval_eq_zero_of_mem_rootSet x.property) 1⟩⟩
  apply Equiv.ofBijective step
  apply Function.Injective.bijective_of_nat_card_le _ (le_refl _)
  intro x y same
  exact Subtype.ext (frobenius_injective (F := F) (congrArg Subtype.val same))

theorem rootPermutation_apply {F K : Type*} [Field F] [Finite F] [DecidableEq F]
    [Field K] [Algebra F K] (fiber : F[X]) (x : fiber.rootSet K) :
    (rootPermutation fiber x).val = x.val ^ Nat.card F := rfl

theorem rootPermutation_pow {F K : Type*} [Field F] [Finite F] [DecidableEq F]
    [Field K] [Algebra F K] (fiber : F[X]) (x : fiber.rootSet K) (n : Nat) :
    ((rootPermutation fiber ^ n) x).val = (fun z : K => z ^ Nat.card F)^[n] x.val := by
  induction n with
  | zero => rfl
  | succ n ih => rw [pow_succ', Perm.mul_apply, rootPermutation_apply, ih, iterate_succ_apply']

theorem factor_same_cycle {F K : Type*} [Field F] [Finite F] [DecidableEq F]
    [Field K] [Algebra F K] (fiber factor : F[X]) (irreducible : Irreducible factor)
    (x y : fiber.rootSet K) (xroot : aeval x.val factor = 0) :
    (rootPermutation fiber).SameCycle x y ↔ aeval y.val factor = 0 := by
  classical
  let := (fiber.rootSet_finite K).to_subtype
  constructor
  · intro same
    obtain ⟨n, equal⟩ := same.exists_nat_pow_eq
    rw [← equal, rootPermutation_pow]
    exact IrreducibleFrobeniusOrbit.iterate_preserves_root factor x.val xroot n
  · intro yroot
    obtain ⟨n, _, equal⟩ := IrreducibleFrobeniusOrbit.roots_one_orbit
      factor irreducible x.val y.val xroot yroot
    refine ⟨(n : Int), ?_⟩
    rw [zpow_natCast]
    apply Subtype.ext
    rw [rootPermutation_pow, equal]

theorem factor_count {F K : Type*} [Field F] [Finite F] [DecidableEq F]
    [Field K] [DecidableEq K] [Algebra F K] (fiber : F[X]) (factors : Finset F[X])
    (complete : fiber = ∏ f ∈ factors, f)
    (irreducible : ∀ f ∈ factors, Irreducible f)
    (coprime : (factors : Set F[X]).Pairwise IsCoprime)
    (split : ∀ f ∈ factors, ∃ x : K, aeval x f = 0) :
    letI := (fiber.rootSet_finite K).fintype
    factors.card = ProjectiveCycleParity.cycleCount (rootPermutation (K := K) fiber) := by
  classical
  let := (fiber.rootSet_finite K).fintype
  have unique := fun x : fiber.rootSet K => FrobeniusFactorCycles.unique_root_factor
    fiber factors complete coprime x.val (aeval_eq_zero_of_mem_rootSet x.property)
  let assign : fiber.rootSet K → factors := fun x =>
    ⟨Classical.choose (unique x), (Classical.choose_spec (unique x)).1.1⟩
  have assignedRoot : ∀ x, aeval x.val (assign x).val = 0 := fun x =>
    (Classical.choose_spec (unique x)).1.2
  have assignedUnique : ∀ x f, f ∈ factors → aeval x.val f = 0 → (assign x).val = f := by
    intro x f member root
    exact ((Classical.choose_spec (unique x)).2 f ⟨member, root⟩).symm
  have classes : ∀ x y, (rootPermutation fiber).SameCycle x y ↔ assign x = assign y := by
    intro x y
    rw [factor_same_cycle fiber (assign x).val (irreducible _ (assign x).property) x y (assignedRoot x)]
    constructor
    · intro root
      exact Subtype.ext (assignedUnique y (assign x).val (assign x).property root).symm
    · intro equal
      rw [equal]
      exact assignedRoot y
  have surjective : Surjective assign := by
    intro f
    obtain ⟨x, root⟩ := split f.val f.property
    have fiberNonzero : fiber ≠ 0 := by
      rw [complete]
      exact Finset.prod_ne_zero_iff.mpr (fun g member => (irreducible g member).ne_zero)
    have fiberRoot : aeval x fiber = 0 :=
      (FrobeniusFactorCycles.complete_factor_root_iff fiber factors complete x).mpr
        ⟨f.val, f.property, root⟩
    let r : fiber.rootSet K := ⟨x, (mem_rootSet_of_ne fiberNonzero).mpr fiberRoot⟩
    exact ⟨r, Subtype.ext (assignedUnique r f.val f.property root)⟩
  let quotientAssign : PermutationOrbitCount.Orbits (rootPermutation (K := K) fiber) → factors :=
    Quotient.lift assign (fun x y same => (classes x y).mp same)
  have bijective : Bijective quotientAssign := by
    constructor
    · intro a b
      induction a using Quotient.inductionOn with | h x =>
        induction b using Quotient.inductionOn with | h y =>
          intro same
          exact Quotient.sound ((classes x y).mpr same)
    · intro f
      obtain ⟨x, same⟩ := surjective f
      exact ⟨Quotient.mk _ x, same⟩
  have counted := Nat.card_congr (Equiv.ofBijective quotientAssign bijective)
  rw [PermutationOrbitCount.orbit_card, Nat.card_eq_fintype_card, Fintype.card_coe] at counted
  exact counted.symm

end Cryptopals.FrobeniusFactorCount
