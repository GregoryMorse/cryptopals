import TwistUnsignedOracle
import Mathlib.Data.Nat.ChineseRemainder

/-! The seven signed x-only residues include the true scalar's CRT class.
    This models the mathematical coverage of the hosts' sign-mask enumeration;
    source-level loop and generalized-CRT refinement are separate obligations. -/
namespace Cryptopals.TwistSignedCRT

open Cryptopals.TwistUnsignedOracle

def factors : List Nat := [11, 107, 197, 1621, 105143, 405373, 2323367]

theorem factors_pairwise : factors.Pairwise Nat.Coprime := by decide

theorem factors_nonzero : ∀ modulus ∈ factors, modulus ≠ 0 := by
  simp [factors]

theorem factors_product : factors.prod = 37220200115549684379403037 := by
  decide

def signedResidue (unsigned modulus : Nat) (positiveSign : Bool) : Nat :=
  if positiveSign then unsigned else (modulus - unsigned) % modulus

def correctSign (secret modulus : Nat) : Bool :=
  decide (secret % modulus ≤ modulus - secret % modulus)

def crtCandidate (unsigned : Nat → Nat) (signs : Nat → Bool) : Nat :=
  Nat.chineseRemainderOfList
    (fun modulus => signedResidue (unsigned modulus) modulus (signs modulus))
    (fun modulus => modulus) factors factors_pairwise

theorem selected_residue_correct (secret modulus : Nat) (positive : 0 < modulus) :
    signedResidue (unsignedResidue modulus secret) modulus
      (correctSign secret modulus) % modulus = secret % modulus := by
  let residue := secret % modulus
  have within : residue < modulus := Nat.mod_lt secret positive
  by_cases sign : residue ≤ modulus - residue
  · simp [signedResidue, correctSign, unsignedResidue, residue, sign]
  · have smaller : modulus - residue ≤ residue := by omega
    have complement : modulus - (modulus - residue) = residue := by omega
    simp [signedResidue, correctSign, unsignedResidue, residue, sign,
      min_eq_right smaller, complement, Nat.mod_eq_of_lt within]

/-- One of the hosts' `2^7` sign masks reconstructs the actual secret class.
    The theorem applies to every natural secret, including values above one
    complete attack-modulus turn. -/
theorem correct_sign_mask_recovers_secret (secret : Nat) :
    crtCandidate (fun modulus => unsignedResidue modulus secret)
      (correctSign secret) =
        secret % 37220200115549684379403037 := by
  have congruent := Nat.chineseRemainderOfList_modEq_unique
    (fun modulus => signedResidue (unsignedResidue modulus secret)
      modulus (correctSign secret modulus))
    (fun modulus => modulus) factors factors_pairwise
    (z := secret) (by
      intro modulus member
      change secret % modulus =
        signedResidue (unsignedResidue modulus secret) modulus
          (correctSign secret modulus) % modulus
      exact (selected_residue_correct secret modulus
        (Nat.pos_of_ne_zero (factors_nonzero modulus member))).symm)
  have within : crtCandidate (fun modulus => unsignedResidue modulus secret)
      (correctSign secret) < factors.prod :=
    Nat.chineseRemainderOfList_lt_prod _ _ factors factors_pairwise
      factors_nonzero
  change secret % factors.prod =
    crtCandidate (fun modulus => unsignedResidue modulus secret)
      (correctSign secret) % factors.prod at congruent
  rw [Nat.mod_eq_of_lt within] at congruent
  rw [← factors_product]
  exact congruent.symm

/-- The source programs enumerate seven choices, so the correct sign choice has
    an ordinary seven-bit representation inside their 128-candidate range. -/
def factorAt (i : Fin 7) : Nat :=
  factors[i.val]'(by simp [factors])

def correctMask (secret : Nat) : Nat :=
  Nat.ofBits (fun i : Fin 7 => correctSign secret (factorAt i))

theorem correctMask_lt (secret : Nat) : correctMask secret < 128 := by
  simpa [correctMask] using
    (Nat.ofBits_lt_two_pow (fun i : Fin 7 => correctSign secret (factorAt i)))

theorem correctMask_bit (secret : Nat) (i : Fin 7) :
    (correctMask secret).testBit i.val = correctSign secret (factorAt i) := by
  simp [correctMask, Nat.testBit_ofBits_lt]

theorem correctMask_covers_factors (secret modulus : Nat)
    (member : modulus ∈ factors) :
    ∃ i : Fin 7, factorAt i = modulus ∧
      (correctMask secret).testBit i.val = correctSign secret modulus := by
  obtain ⟨i, hi⟩ := List.mem_iff_get.mp member
  have ilt : i.val < 7 := by simpa [factors] using i.isLt
  let j : Fin 7 := ⟨i.val, ilt⟩
  have factor_eq : factorAt j = modulus := by simpa [factorAt, j] using hi
  exact ⟨j, factor_eq, factor_eq ▸ correctMask_bit secret j⟩

/-- C# tests bit `index` while enumerating masks from zero through 127. -/
def maskSigns (mask modulus : Nat) : Bool :=
  mask.testBit (factors.idxOf modulus)

def candidateOfMask (unsigned : Nat → Nat) (mask : Nat) : Nat :=
  crtCandidate unsigned (maskSigns mask)

theorem correctMask_sign (secret modulus : Nat)
    (member : modulus ∈ factors) :
    maskSigns (correctMask secret) modulus = correctSign secret modulus := by
  simp only [factors, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals first
    | simpa [maskSigns, factors, factorAt] using
        (correctMask_bit secret ⟨0, by decide⟩)
    | simpa [maskSigns, factors, factorAt] using
        (correctMask_bit secret ⟨1, by decide⟩)
    | simpa [maskSigns, factors, factorAt] using
        (correctMask_bit secret ⟨2, by decide⟩)
    | simpa [maskSigns, factors, factorAt] using
        (correctMask_bit secret ⟨3, by decide⟩)
    | simpa [maskSigns, factors, factorAt] using
        (correctMask_bit secret ⟨4, by decide⟩)
    | simpa [maskSigns, factors, factorAt] using
        (correctMask_bit secret ⟨5, by decide⟩)
    | simpa [maskSigns, factors, factorAt] using
        (correctMask_bit secret ⟨6, by decide⟩)

/-- The specific integer mask visited by the 128-step host enumeration
    reconstructs the victim scalar modulo the combined twist order. -/
theorem correctMask_candidate (secret : Nat) :
    candidateOfMask (fun modulus => unsignedResidue modulus secret)
      (correctMask secret) =
        secret % 37220200115549684379403037 := by
  have congruent := Nat.chineseRemainderOfList_modEq_unique
    (fun modulus => signedResidue (unsignedResidue modulus secret)
      modulus (maskSigns (correctMask secret) modulus))
    (fun modulus => modulus) factors factors_pairwise
    (z := secret) (by
      intro modulus member
      change secret % modulus =
        signedResidue (unsignedResidue modulus secret) modulus
          (maskSigns (correctMask secret) modulus) % modulus
      rw [correctMask_sign secret modulus member]
      exact (selected_residue_correct secret modulus
        (Nat.pos_of_ne_zero (factors_nonzero modulus member))).symm)
  have within : candidateOfMask (fun modulus => unsignedResidue modulus secret)
      (correctMask secret) < factors.prod :=
    Nat.chineseRemainderOfList_lt_prod _ _ factors factors_pairwise
      factors_nonzero
  change secret % factors.prod =
    candidateOfMask (fun modulus => unsignedResidue modulus secret)
      (correctMask secret) % factors.prod at congruent
  rw [Nat.mod_eq_of_lt within] at congruent
  rw [← factors_product]
  exact congruent.symm

theorem some_sign_mask_recovers_secret (secret : Nat) :
    ∃ signs : Nat → Bool,
      crtCandidate (fun modulus => unsignedResidue modulus secret) signs =
        secret % 37220200115549684379403037 :=
  ⟨correctSign secret, correct_sign_mask_recovers_secret secret⟩

end Cryptopals.TwistSignedCRT
