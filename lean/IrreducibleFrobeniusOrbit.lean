import FrobeniusFactorCycles

set_option autoImplicit false

/-! Every root of an irreducible polynomial over a finite field belongs
to one complete Frobenius orbit. No transitivity assumption is supplied. -/
namespace Cryptopals.IrreducibleFrobeniusOrbit

open Polynomial Function

theorem iterate_preserves_root {F K : Type*} [Field F] [Finite F] [DecidableEq F]
    [Field K] [Algebra F K] (f : F[X]) (x : K) (root : aeval x f = 0) (n : Nat) :
    aeval ((fun z : K => z ^ Nat.card F)^[n] x) f = 0 := by
  let := Fintype.ofFinite F
  induction n with
  | zero => exact root
  | succ n ih =>
    rw [iterate_succ_apply']
    have mapped := aeval_algHom_apply (FiniteField.frobeniusAlgHom F K)
      ((fun z : K => z ^ Nat.card F)^[n] x) f
    rw [ih, map_zero] at mapped
    change aeval (((fun z : K => z ^ Nat.card F)^[n] x) ^ Fintype.card F) f = 0 at mapped
    simpa only [Nat.card_eq_fintype_card] using mapped

theorem orbit_injective {F K : Type*} [Field F] [Finite F] [DecidableEq F]
    [Field K] [Algebra F K] (f : F[X]) (irreducible : Irreducible f)
    (x : K) (root : aeval x f = 0) :
    Injective (fun i : Fin f.natDegree => (fun z : K => z ^ Nat.card F)^[i.val] x) := by
  intro i j same
  apply Fin.ext
  apply iterate_injOn_Iio_minimalPeriod (f := fun z : K => z ^ Nat.card F)
      (x := x) _ _ same
  · simpa only [Set.mem_Iio,
      FrobeniusFactorCycles.irreducible_root_minimal_period f irreducible x root] using i.isLt
  · simpa only [Set.mem_Iio,
      FrobeniusFactorCycles.irreducible_root_minimal_period f irreducible x root] using j.isLt

theorem roots_one_orbit {F K : Type*} [Field F] [Finite F] [DecidableEq F]
    [Field K] [Algebra F K] (f : F[X]) (irreducible : Irreducible f)
    (x y : K) (xroot : aeval x f = 0) (yroot : aeval y f = 0) :
    ∃ i < f.natDegree, (fun z : K => z ^ Nat.card F)^[i] x = y := by
  classical
  let := (f.rootSet_finite K).to_subtype
  let orbit : Fin f.natDegree → f.rootSet K := fun i =>
    ⟨(fun z : K => z ^ Nat.card F)^[i.val] x,
      (mem_rootSet_of_ne irreducible.ne_zero).mpr (iterate_preserves_root f x xroot i.val)⟩
  have injective : Injective orbit := by
    intro i j same
    exact orbit_injective f irreducible x xroot (congrArg Subtype.val same)
  have bound : Nat.card (f.rootSet K) ≤ Nat.card (Fin f.natDegree) := by
    simpa only [Nat.card_fin, Nat.card_coe_set_eq] using
      f.ncard_rootSet_le K
  obtain ⟨i, equal⟩ := (injective.bijective_of_nat_card_le bound).2
    ⟨y, (mem_rootSet_of_ne irreducible.ne_zero).mpr yroot⟩
  exact ⟨i.val, i.isLt, congrArg Subtype.val equal⟩

end Cryptopals.IrreducibleFrobeniusOrbit
