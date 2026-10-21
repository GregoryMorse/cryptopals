import SEAEtaNewmanLower
import Mathlib.Tactic

/-! The first group-theoretic step in Savitt's Proposition 3.8. An element of
`Gamma1 N` is a translation modulo the principal subgroup `Gamma N`.
The further prime-by-prime generation argument remains separate. -/
namespace Cryptopals.SEANewmanGeneration

open Matrix.SpecialLinearGroup
open scoped MatrixGroups

/-- Reduce a `Gamma1 N` matrix to `Gamma N` by removing its upper-right
entry with a power of the translation matrix. -/
theorem gamma1_right_translation (N : ℕ) (A : SL(2, ℤ))
    (hA : A ∈ CongruenceSubgroup.Gamma1 N) :
    A * ModularGroup.T ^ (-(A 0 1)) ∈ CongruenceSubgroup.Gamma N := by
  obtain ⟨ha, hd, hc⟩ := (CongruenceSubgroup.Gamma1_mem N A).mp hA
  apply (CongruenceSubgroup.Gamma_mem).mpr
  simp only [Matrix.SpecialLinearGroup.coe_mul,
    ModularGroup.coe_T_zpow]
  constructor
  · simpa [Matrix.mul_apply, Fin.sum_univ_two] using ha
  constructor
  · simp [Matrix.mul_apply, Fin.sum_univ_two, ha]
  constructor
  · simpa [Matrix.mul_apply, Fin.sum_univ_two] using hc
  · simpa [Matrix.mul_apply, Fin.sum_univ_two, hc] using hd

/-- `Gamma(N)` together with `T` generates `Gamma1(N)`, the first reduction
in Savitt's Proposition 3.8. The later prime-by-prime reduction from a
larger principal level remains to be proved. -/
theorem gamma1_le_of_principal_and_translation (N : ℕ)
    (G : Subgroup SL(2, ℤ))
    (principal : CongruenceSubgroup.Gamma N ≤ G)
    (translation : ModularGroup.T ∈ G) :
    CongruenceSubgroup.Gamma1 N ≤ G := by
  intro A hA
  let k : ℤ := A 0 1
  have reduced : A * ModularGroup.T ^ (-k) ∈ G :=
    principal (gamma1_right_translation N A hA)
  have power : ModularGroup.T ^ k ∈ G := G.zpow_mem translation k
  have product : A = (A * ModularGroup.T ^ (-k)) * ModularGroup.T ^ k := by
    group
  rw [product]
  exact G.mul_mem reduced power

end Cryptopals.SEANewmanGeneration
