import SEAAtkinFiberOrbit

set_option autoImplicit false

/-! The algebraic factor side of the projective parity bridge. Irreducible
degree is the exact root period; complete coprime factors partition roots. -/
namespace Cryptopals.FrobeniusFactorCycles

open Polynomial

theorem irreducible_root_period_iff {F K : Type*} [Field F] [Finite F] [DecidableEq F]
    [Field K] [Algebra F K] (factor : F[X]) (irreducible : Irreducible factor)
    (root : K) (vanishes : aeval root factor=0) (n : Nat) :
    Function.IsPeriodicPt (fun x : K => x^Nat.card F) n root ↔ factor.natDegree ∣ n := by
  rw [SEAAtkinFiberOrbit.frobenius_period_iff_power,
    irreducible.natDegree_dvd_iff_dvd_X_pow_card_pow_sub_X,
    ← irreducible.dvd_iff_aeval_eq_zero vanishes]
  simp only [map_sub,aeval_X_pow,aeval_X,sub_eq_zero]

theorem irreducible_root_minimal_period {F K : Type*} [Field F] [Finite F] [DecidableEq F]
    [Field K] [Algebra F K] (factor : F[X]) (irreducible : Irreducible factor)
    (root : K) (vanishes : aeval root factor=0) :
    Function.minimalPeriod (fun x : K => x^Nat.card F) root = factor.natDegree := by
  apply Nat.dvd_antisymm
  · exact ((irreducible_root_period_iff factor irreducible root vanishes factor.natDegree).mpr
      (dvd_refl factor.natDegree)).minimalPeriod_dvd
  · exact (irreducible_root_period_iff factor irreducible root vanishes _).mp
      (Function.isPeriodicPt_iff_minimalPeriod_dvd.mpr (dvd_refl _))

theorem complete_factor_root_iff {F K : Type*} [Field F] [DecidableEq F]
    [Field K] [Algebra F K] (fiber : F[X]) (factors : Finset F[X])
    (complete : fiber=∏ f∈factors,f) (root : K) :
    aeval root fiber=0 ↔ ∃ f∈factors, aeval root f=0 := by
  rw [complete,map_prod]
  exact Finset.prod_eq_zero_iff

theorem coprime_no_common_root {F K : Type*} [Field F] [Field K] [Algebra F K]
    (f g : F[X]) (coprime : IsCoprime f g) (root : K)
    (left : aeval root f=0) (right : aeval root g=0) : False := by
  obtain ⟨a,b,identity⟩ := coprime
  have evaluated := congrArg (aeval root) identity
  have impossible : (0 : K)=1 := by simpa only [map_add,map_mul,left,right,mul_zero,zero_add,map_one] using evaluated
  exact zero_ne_one impossible

theorem unique_root_factor {F K : Type*} [Field F] [DecidableEq F]
    [Field K] [Algebra F K] (fiber : F[X]) (factors : Finset F[X])
    (complete : fiber=∏ f∈factors,f) (coprime : (factors : Set F[X]).Pairwise IsCoprime)
    (root : K) (vanishes : aeval root fiber=0) :
    ∃! f, f∈factors ∧ aeval root f=0 := by
  obtain ⟨f,member,zero⟩ := (complete_factor_root_iff fiber factors complete root).mp vanishes
  refine ⟨f,⟨member,zero⟩,?_⟩
  intro g accepted
  by_contra different
  exact coprime_no_common_root f g (coprime member accepted.1 (Ne.symm different))
    root zero accepted.2

end Cryptopals.FrobeniusFactorCycles
