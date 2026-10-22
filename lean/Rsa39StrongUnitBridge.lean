import Rsa39PrimeWitnessCompleteness
import Rsa39WitnessTable
import Mathlib.Algebra.Group.Commute.Units

/-!
The exact source strong-liar set as roots in the finite unit group.
No primality or quarter-count assumption is used: passing forces a unit,
and the finite source base interval is put in bijection with its passing
units. This is the entry point for the algebraic count in Round 04f.4a.
-/

namespace Cryptopals.Rsa39StrongUnitBridge

open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39PrimeWitnessCompleteness
open Cryptopals.Rsa39WitnessTable

def ResidueStrongPass (modulus : Nat) (value : ZMod modulus) : Prop :=
  let parts := splitTwos (modulus - 1)
  value ^ parts.1 = 1 ∨
    ∃ count : Nat, count < parts.2 ∧ value ^ (parts.1 * 2^count) = -1

theorem strongPass_iff_residue (modulus basis : Nat) (hModulus : 3 ≤ modulus) :
    strongPass modulus basis ↔ ResidueStrongPass modulus (basis : ZMod modulus) := by
  have hOne : 1 < modulus := by omega
  have hMinus : modulus - 1 < modulus := by omega
  simp only [strongPass, ResidueStrongPass]
  constructor
  · rintro (hInitial | ⟨count, hCount, hPower⟩)
    · exact Or.inl (by simpa only [Nat.cast_one] using
        (powMod_eq_iff_zmod modulus basis _ 1 hOne).mp hInitial)
    · exact Or.inr ⟨count, hCount, by
        simpa only [cast_modulus_minus_one modulus (by omega)] using
          (powMod_eq_iff_zmod modulus basis _ (modulus - 1) hMinus).mp hPower⟩
  · rintro (hInitial | ⟨count, hCount, hPower⟩)
    · exact Or.inl ((powMod_eq_iff_zmod modulus basis _ 1 hOne).mpr
        (by simpa only [Nat.cast_one] using hInitial))
    · exact Or.inr ⟨count, hCount,
        (powMod_eq_iff_zmod modulus basis _ (modulus - 1) hMinus).mpr
          (by simpa only [cast_modulus_minus_one modulus (by omega)] using hPower)⟩

theorem residueStrongPass_isUnit (modulus : Nat) (hModulus : 3 ≤ modulus)
    (value : ZMod modulus) (hPass : ResidueStrongPass modulus value) : IsUnit value := by
  have hOdd := splitTwos_odd (modulus - 1) (by omega)
  have hPart : (splitTwos (modulus - 1)).1 ≠ 0 := by
    intro hZero
    simp only [hZero, Nat.zero_mod, Nat.zero_ne_one] at hOdd
  rcases hPass with hInitial | ⟨count, _, hPower⟩
  · apply (isUnit_pow_iff hPart).mp
    rw [hInitial]
    exact isUnit_one
  · apply (isUnit_pow_iff (Nat.mul_ne_zero hPart (pow_ne_zero _ (by decide : (2 : Nat) ≠ 0)))).mp
    rw [hPower]
    exact isUnit_one.neg

theorem strongPass_coprime (modulus basis : Nat) (hModulus : 3 ≤ modulus)
    (hPass : strongPass modulus basis) : Nat.Coprime basis modulus :=
  (ZMod.isUnit_iff_coprime basis modulus).mp
    (residueStrongPass_isUnit modulus hModulus _
      ((strongPass_iff_residue modulus basis hModulus).mp hPass))

noncomputable def passingUnits (modulus : Nat) [NeZero modulus] :
    Finset (ZMod modulus)ˣ := by
  classical
  exact Finset.univ.filter (fun unit => ResidueStrongPass modulus (unit : ZMod modulus))

theorem passingUnits_mem (modulus : Nat) [NeZero modulus] (unit : (ZMod modulus)ˣ) :
    unit ∈ passingUnits modulus ↔ ResidueStrongPass modulus (unit : ZMod modulus) := by
  classical
  simp only [passingUnits, Finset.mem_filter, Finset.mem_univ, true_and]

theorem fullPassingSamples_card_units (modulus : Nat) [NeZero modulus]
    (hModulus : 3 ≤ modulus) (hOdd : modulus % 2 = 1) :
    (fullPassingSamples modulus).card = (passingUnits modulus).card := by
  classical
  have : Fact (1 < modulus) := ⟨by omega⟩
  have hStrong (sample : Fin (modulus - 1)) (hMember : sample ∈ fullPassingSamples modulus) :
      strongPass modulus (1 + sample.val) := by
    apply (witnessPass_iff_strongPass modulus _ hModulus hOdd (by omega) (by omega)).mp
    exact (Finset.mem_filter.mp hMember).2
  let forward (sample : Fin (modulus - 1)) (hMember : sample ∈ fullPassingSamples modulus) :
      (ZMod modulus)ˣ :=
    ZMod.unitOfCoprime (1 + sample.val) (strongPass_coprime modulus _ hModulus (hStrong sample hMember))
  apply Finset.card_bij forward
  · intro sample hMember
    apply (passingUnits_mem modulus _).mpr
    rw [show ((forward sample hMember : (ZMod modulus)ˣ) : ZMod modulus) =
        (1 + sample.val : Nat) from ZMod.coe_unitOfCoprime _ _]
    exact (strongPass_iff_residue modulus _ hModulus).mp (hStrong sample hMember)
  · intro a ha b hb hEqual
    have hCasts := congrArg (fun unit : (ZMod modulus)ˣ => (unit : ZMod modulus).val) hEqual
    simp only [forward, ZMod.coe_unitOfCoprime, ZMod.val_natCast] at hCasts
    rw [Nat.mod_eq_of_lt (by omega : 1 + a.val < modulus),
      Nat.mod_eq_of_lt (by omega : 1 + b.val < modulus)] at hCasts
    apply Fin.ext
    omega
  · intro unit hMember
    have hValueLt : (unit : ZMod modulus).val < modulus := ZMod.val_lt _
    have hValuePositive : 0 < (unit : ZMod modulus).val := by
      have hNonzero : (unit : ZMod modulus) ≠ 0 := Units.ne_zero unit
      have hNot : (unit : ZMod modulus).val ≠ 0 := by
        intro hZero
        apply hNonzero
        apply ZMod.val_injective
        simpa only [ZMod.val_zero] using hZero
      omega
    let sample : Fin (modulus - 1) := ⟨(unit : ZMod modulus).val - 1, by omega⟩
    have hCast : ((1 + sample.val : Nat) : ZMod modulus) = (unit : ZMod modulus) := by
      have hValue : 1 + sample.val = (unit : ZMod modulus).val := by dsimp only [sample]; omega
      rw [hValue, ZMod.natCast_zmod_val]
    have hStrongUnit : strongPass modulus (1 + sample.val) :=
      (strongPass_iff_residue modulus _ hModulus).mpr
        (hCast ▸ (passingUnits_mem modulus unit).mp hMember)
    have hSample : sample ∈ fullPassingSamples modulus := by
      apply Finset.mem_filter.mpr
      exact ⟨Finset.mem_univ _,
        (witnessPass_iff_strongPass modulus _ hModulus hOdd (by omega) (by omega)).mpr hStrongUnit⟩
    refine ⟨sample, hSample, ?_⟩
    apply Units.ext
    exact (ZMod.coe_unitOfCoprime _ _).trans hCast

end Cryptopals.Rsa39StrongUnitBridge
