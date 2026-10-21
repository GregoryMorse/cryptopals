import SEAEtaCharacterRatio
import SEAEtaNewmanConditions
import Mathlib.Tactic

/-! The matrix-congruence side of Newman's eta-quotient argument. The
corresponding finite-character obligation is discharged in
`SEAEtaSourceModularity`. -/
namespace Cryptopals.SEAEtaCongruenceBridge

open scoped MatrixGroups

def modulus (ell : ℕ) : ℕ := Nat.gcd 12 (ell - 1)

theorem modulus_dvd_level_sub_one (ell : ℕ) : modulus ell ∣ ell - 1 :=
  Nat.gcd_dvd_right 12 (ell - 1)

/-- The finite host search chooses exactly the additive order of
`ell-1` modulo 12; this is `12 / gcd(12,ell-1)`. -/
theorem source_s_eq_twelve_div_modulus (ell : ℕ) :
    SEAEtaParameters.sourceS ell = 12 / modulus ell := by
  let x : ZMod 12 := (ell - 1 : ℕ)
  have horder : addOrderOf x = 12 / modulus ell := by
    simpa only [x, modulus] using ZMod.addOrderOf_coe (ell - 1) (by norm_num : 12 ≠ 0)
  have sourceDvd : 12 ∣ SEAEtaParameters.sourceS ell * (ell - 1) :=
    Nat.dvd_of_mod_eq_zero (SEAEtaParameters.source_s_divisible ell)
  have sourceZero : SEAEtaParameters.sourceS ell • x = 0 := by
    have castZero :
        ((SEAEtaParameters.sourceS ell * (ell - 1) : ℕ) : ZMod 12) = 0 :=
      (ZMod.natCast_eq_zero_iff _ 12).mpr sourceDvd
    simpa only [x, nsmul_eq_mul, Nat.cast_mul] using castZero
  have orderDvd : addOrderOf x ∣ SEAEtaParameters.sourceS ell :=
    (addOrderOf_dvd_iff_nsmul_eq_zero).mpr sourceZero
  have modulusPos : 0 < modulus ell := by
    exact Nat.gcd_pos_of_pos_left (ell - 1) (by norm_num)
  have modulusLe : modulus ell ≤ 12 :=
    Nat.le_of_dvd (by norm_num) (Nat.gcd_dvd_left 12 (ell - 1))
  have orderPos : 0 < addOrderOf x := by
    rw [horder]
    exact Nat.div_pos modulusLe modulusPos
  have orderZero : addOrderOf x • x = 0 := addOrderOf_nsmul_eq_zero x
  have orderCastZero :
      ((addOrderOf x * (ell - 1) : ℕ) : ZMod 12) = 0 := by
    simpa only [x, nsmul_eq_mul, Nat.cast_mul] using orderZero
  have orderDvd12 : 12 ∣ addOrderOf x * (ell - 1) :=
    (ZMod.natCast_eq_zero_iff _ 12).mp orderCastZero
  have orderDivisible : (addOrderOf x * (ell - 1)) % 12 = 0 :=
    Nat.mod_eq_zero_of_dvd orderDvd12
  have minimal := SEAEtaParameters.source_s_minimal ell (addOrderOf x)
    orderPos orderDivisible
  have lower := Nat.le_of_dvd (SEAEtaParameters.source_s_positive ell) orderDvd
  exact horder ▸ Nat.le_antisymm minimal lower

theorem source_s_mul_modulus (ell : ℕ) :
    SEAEtaParameters.sourceS ell * modulus ell = 12 := by
  rw [source_s_eq_twelve_div_modulus]
  exact Nat.div_mul_cancel (Nat.gcd_dvd_left 12 (ell - 1))

theorem source_character_power_order (ell : ℕ) (A : SL(2, ℤ)) :
    ((SEAEtaMultiplierSquare.etaSquareFactor A) ^
      SEAEtaParameters.sourceS ell) ^ modulus ell = 1 := by
  rw [← pow_mul, source_s_mul_modulus]
  exact SEAEtaMultiplierSquare.eta_square_character_pow_twelve A

theorem level_cast_eq_one (ell d : ℕ) (positive : 0 < ell)
    (divides : d ∣ ell - 1) : (ell : ZMod d) = 1 := by
  have subCast : ((ell - 1 : ℕ) : ℤ) = (ell : ℤ) - 1 := by omega
  have integerDivides : (d : ℤ) ∣ (ell : ℤ) - 1 := by
    rw [← subCast]
    exact_mod_cast divides
  have castZero : (((ell : ℤ) - 1 : ℤ) : ZMod d) = 0 :=
    (ZMod.intCast_zmod_eq_zero_iff_dvd _ d).mpr integerDivides
  exact sub_eq_zero.mp (by simpa using castZero)

/-- Scaling-conjugation preserves every matrix entry modulo a divisor of
`ell-1`. This is the arithmetic bridge from Savitt's multiplier to the
source-selected Newman exponent. -/
theorem scaled_matrix_mod_eq (ell d : ℕ) (positive : 0 < ell)
    (divides : d ∣ ell - 1) (A : SL(2, ℤ))
    (member : A ∈ CongruenceSubgroup.Gamma0 ell) :
    ∃ B : SL(2, ℤ),
      (∀ i j : Fin 2, (B i j : ZMod d) = (A i j : ZMod d)) ∧
      SEAEtaGamma0Matrix.scaleUpper ell positive (A • UpperHalfPlane.I) =
        B • SEAEtaGamma0Matrix.scaleUpper ell positive UpperHalfPlane.I ∧
      UpperHalfPlane.denom (B : GL (Fin 2) ℝ)
          (SEAEtaGamma0Matrix.scaleUpper ell positive UpperHalfPlane.I) =
        UpperHalfPlane.denom (A : GL (Fin 2) ℝ) UpperHalfPlane.I := by
  obtain ⟨B, h00, h01, h10, h11⟩ :=
    SEAEtaGamma0Matrix.gamma0_scaled_matrix ell A member
  refine ⟨B, ?_, ?_, ?_⟩
  · intro i j
    have ellOne := level_cast_eq_one ell d positive divides
    fin_cases i <;> fin_cases j
    · change (B 0 0 : ZMod d) = (A 0 0 : ZMod d)
      exact congrArg (fun x : ℤ => (x : ZMod d)) h00
    · change (B 0 1 : ZMod d) = (A 0 1 : ZMod d)
      have casted : (B 0 1 : ZMod d) =
          (ell : ZMod d) * (A 0 1 : ZMod d) := by
        simpa only [Int.cast_mul, Int.cast_natCast] using
          congrArg (fun x : ℤ => (x : ZMod d)) h01
      simpa only [ellOne, one_mul] using casted
    · have casted : (ell : ZMod d) * (B 1 0 : ZMod d) =
          (A 1 0 : ZMod d) := by
        simpa only [Int.cast_mul, Int.cast_natCast] using
          congrArg (fun x : ℤ => (x : ZMod d)) h10
      change (B 1 0 : ZMod d) = (A 1 0 : ZMod d)
      simpa only [ellOne, one_mul] using casted
    · change (B 1 1 : ZMod d) = (A 1 1 : ZMod d)
      exact congrArg (fun x : ℤ => (x : ZMod d)) h11
  · apply UpperHalfPlane.ext
    change (ell : ℂ) * ↑(A • UpperHalfPlane.I) =
      ↑(B • SEAEtaGamma0Matrix.scaleUpper ell positive UpperHalfPlane.I)
    rw [UpperHalfPlane.coe_specialLinearGroup_apply A UpperHalfPlane.I,
      UpperHalfPlane.coe_specialLinearGroup_apply B]
    change (ell : ℂ) *
        (((A 0 0 : ℂ) * (UpperHalfPlane.I : ℂ) + (A 0 1 : ℂ)) /
          ((A 1 0 : ℂ) * (UpperHalfPlane.I : ℂ) + (A 1 1 : ℂ))) =
      (((B 0 0 : ℂ) * ((ell : ℂ) * (UpperHalfPlane.I : ℂ)) +
          (B 0 1 : ℂ)) /
        ((B 1 0 : ℂ) * ((ell : ℂ) * (UpperHalfPlane.I : ℂ)) +
          (B 1 1 : ℂ)))
    have numerator :
        (B 0 0 : ℂ) * ((ell : ℂ) * (UpperHalfPlane.I : ℂ)) +
          (B 0 1 : ℂ) =
        (ell : ℂ) * ((A 0 0 : ℂ) * (UpperHalfPlane.I : ℂ) +
          (A 0 1 : ℂ)) := by
      rw [h00, h01]
      push_cast
      ring
    have denominator :
        (B 1 0 : ℂ) * ((ell : ℂ) * (UpperHalfPlane.I : ℂ)) +
          (B 1 1 : ℂ) =
        (A 1 0 : ℂ) * (UpperHalfPlane.I : ℂ) + (A 1 1 : ℂ) := by
      rw [h11]
      have scaled : (ell : ℂ) * (B 1 0 : ℂ) = (A 1 0 : ℂ) := by
        exact_mod_cast h10
      calc
        _ = ((ell : ℂ) * (B 1 0 : ℂ)) * (UpperHalfPlane.I : ℂ) +
            (A 1 1 : ℂ) := by ring
        _ = _ := by rw [scaled]
    rw [numerator, denominator]
    ring

  · change (B 1 0 : ℂ) * ((ell : ℂ) * (UpperHalfPlane.I : ℂ)) +
        (B 1 1 : ℂ) =
      (A 1 0 : ℂ) * (UpperHalfPlane.I : ℂ) + (A 1 1 : ℂ)
    rw [h11]
    have scaled : (ell : ℂ) * (B 1 0 : ℂ) = (A 1 0 : ℂ) := by
      exact_mod_cast h10
    calc
      _ = ((ell : ℂ) * (B 1 0 : ℂ)) * (UpperHalfPlane.I : ℂ) +
          (A 1 1 : ℂ) := by ring
      _ = _ := by rw [scaled]

/-- The character property needed for source-specific modularity: the
selected power of `eta²` depends only on the matrix modulo `gcd(12,ell-1)`.
`SEAEtaSourceModularity` proves this property for every level. -/
def CharacterPowerFactors (ell : ℕ) : Prop :=
  ∀ A B : SL(2, ℤ),
    (∀ i j : Fin 2, (A i j : ZMod (modulus ell)) =
      (B i j : ZMod (modulus ell))) →
    (SEAEtaMultiplierSquare.etaSquareFactor A) ^
        SEAEtaParameters.sourceS ell =
      (SEAEtaMultiplierSquare.etaSquareFactor B) ^
        SEAEtaParameters.sourceS ell

theorem character_power_factors_of_modulus_one (ell : ℕ)
    (unitModulus : modulus ell = 1) : CharacterPowerFactors ell := by
  intro A B _
  have hA := source_character_power_order ell A
  have hB := source_character_power_order ell B
  rw [unitModulus, pow_one] at hA hB
  exact hA.trans hB.symm

theorem source_eta_factor_one_of_character_congruence
    (ell : ℕ) (positive : 0 < ell)
    (factors : CharacterPowerFactors ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell) :
    SEAEtaGamma0Character.etaFactor ell (SEAEtaParameters.sourceS ell) A = 1 := by
  obtain ⟨B, congruent, action, equalDenom⟩ :=
    scaled_matrix_mod_eq ell (modulus ell) positive
      (modulus_dvd_level_sub_one ell) A member
  have equalPower := (factors A B) (fun i j => (congruent i j).symm)
  have nonzero : SEAEtaMultiplierSquare.etaSquareFactor B ≠ 0 := by
    intro zero
    have root := SEAEtaMultiplierSquare.eta_square_character_pow_twelve B
    change (SEAEtaMultiplierSquare.etaSquareFactor B)^12 = 1 at root
    simp [zero] at root
  rw [SEAEtaCharacterRatio.eta_factor_eq_for_scaled ell
    (SEAEtaParameters.sourceS ell) positive A B member action equalDenom,
    div_pow, equalPower]
  exact div_self (pow_ne_zero _ nonzero)

theorem source_quotient_gamma0_of_character_congruence
    (ell : ℕ) (positive : 0 < ell)
    (factors : CharacterPowerFactors ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : UpperHalfPlane) :
    SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
        (A • z) =
      SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) z := by
  rw [SEAEtaGamma0Character.eta_factor_transform ell
    (SEAEtaParameters.sourceS ell) positive A member z]
  rw [source_eta_factor_one_of_character_congruence ell positive factors A member]
  ring

/-- Level two already has trivial source eta character: its selected
exponent is 12, so the discriminant transformation alone suffices. -/
theorem source_quotient_gamma0_level_two
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 2)
    (z : UpperHalfPlane) :
    SEAEtaHolomorphic.quotientOnH 2 (SEAEtaParameters.sourceS 2)
        (A • z) =
      SEAEtaHolomorphic.quotientOnH 2 (SEAEtaParameters.sourceS 2) z := by
  apply source_quotient_gamma0_of_character_congruence 2 (by norm_num)
    (character_power_factors_of_modulus_one 2 (by decide)) A member z

end Cryptopals.SEAEtaCongruenceBridge
