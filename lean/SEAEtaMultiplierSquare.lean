import SEANewmanGeneration
import Mathlib.NumberTheory.ModularForms.Discriminant
import Mathlib.Tactic

/-! The integer-weight square of Dedekind eta has a constant finite
multiplier on `SL₂(ℤ)`. This is the analytic object in Savitt's Newman proof;
its congruence-level formula is a separate remaining theorem. -/
namespace Cryptopals.SEAEtaMultiplierSquare

open Complex UpperHalfPlane ModularForm
open scoped MatrixGroups Manifold

noncomputable def etaSquare (z : ℍ) : ℂ := (ModularForm.eta z)^2

noncomputable def factor (A : SL(2, ℤ)) (z : ℍ) : ℂ :=
  etaSquare (A • z) / (denom (A : GL (Fin 2) ℝ) z * etaSquare z)

theorem eta_square_nonzero (z : ℍ) : etaSquare z ≠ 0 :=
  pow_ne_zero _ (ModularForm.eta_ne_zero z.2)

theorem eta_square_holomorphic : MDiff etaSquare := by
  rw [UpperHalfPlane.mdifferentiable_iff]
  have analyticOn : DifferentiableOn ℂ
      (fun x : ℂ => (ModularForm.eta x)^2) upperHalfPlaneSet := by
    intro z upper
    exact (differentiableAt_eta_of_mem_upperHalfPlaneSet upper).pow 2
      |>.differentiableWithinAt
  apply analyticOn.congr
  intro z upper
  simp [etaSquare, ofComplex_apply_of_im_pos upper]

theorem factor_continuous (A : SL(2, ℤ)) : Continuous (factor A) := by
  have etaContinuous : Continuous etaSquare := eta_square_holomorphic.continuous
  have actionContinuous : Continuous (fun z : ℍ => A • z) := by
    simpa only [ModularGroup.sl_moeb] using
      (continuous_const_smul (A : GL (Fin 2) ℝ))
  have denContinuous : Continuous (fun z : ℍ => denom (A : GL (Fin 2) ℝ) z) :=
    (mdifferentiable_denom _).continuous
  exact (etaContinuous.comp actionContinuous).div
    (denContinuous.mul etaContinuous)
    (fun z => mul_ne_zero (denom_ne_zero _ z) (eta_square_nonzero z))

/-- The eta-squared multiplier is constrained to the twelfth roots of unity
because its twelfth power is the level-one discriminant. -/
theorem factor_pow_twelve (A : SL(2, ℤ)) (z : ℍ) :
    (factor A z)^12 = 1 := by
  have delta := SEAEtaGamma0Discriminant.discriminant_transform A z
  have denNonzero : denom (A : GL (Fin 2) ℝ) z ≠ 0 := denom_ne_zero _ z
  have etaNonzero := eta_square_nonzero z
  unfold factor etaSquare
  rw [div_pow, mul_pow]
  have delta' : (ModularForm.eta (↑(A • z) : ℂ))^24 =
      (denom (A : GL (Fin 2) ℝ) z)^12 *
        (ModularForm.eta (z : ℂ))^24 := by
    simpa only [CuspForm.coe_discriminant, ModularForm.discriminant] using delta
  have expanded : ((ModularForm.eta (↑(A • z) : ℂ))^2)^12 =
      (denom (A : GL (Fin 2) ℝ) z)^12 *
        ((ModularForm.eta (z : ℂ))^2)^12 := by
    simpa only [← pow_mul, Nat.reduceMul] using delta'
  rw [expanded]
  exact div_self (mul_ne_zero (pow_ne_zero _ denNonzero)
    (pow_ne_zero _ etaNonzero))

theorem factor_constant (A : SL(2, ℤ)) (z w : ℍ) :
    factor A z = factor A w :=
  SEAEtaGamma0Character.finite_root_continuous_const
    (factor A) (factor_continuous A) (factor_pow_twelve A) z w

noncomputable def etaSquareFactor (A : SL(2, ℤ)) : ℂ :=
  factor A UpperHalfPlane.I

theorem eta_square_transform (A : SL(2, ℤ)) (z : ℍ) :
    etaSquare (A • z) =
      etaSquareFactor A * denom (A : GL (Fin 2) ℝ) z * etaSquare z := by
  have h := factor_constant A z UpperHalfPlane.I
  unfold factor at h
  rw [div_eq_iff (mul_ne_zero (denom_ne_zero _ z) (eta_square_nonzero z))] at h
  simpa only [etaSquareFactor, factor, mul_assoc] using h

theorem denom_cocycle_sl (A B : SL(2, ℤ)) (z : ℍ) :
    denom ((A * B : SL(2, ℤ)) : GL (Fin 2) ℝ) z =
      denom (A : GL (Fin 2) ℝ) (↑(B • z) : ℂ) *
        denom (B : GL (Fin 2) ℝ) z := by
  have h := UpperHalfPlane.denom_cocycle
    (A : GL (Fin 2) ℝ) (B : GL (Fin 2) ℝ) z.im_ne_zero
  have hB : (↑(B • z) : ℂ) =
      num (B : GL (Fin 2) ℝ) z / denom (B : GL (Fin 2) ℝ) z := by
    rw [UpperHalfPlane.coe_specialLinearGroup_apply]
    simp [UpperHalfPlane.num, UpperHalfPlane.denom]
  rw [← hB] at h
  simpa only [map_mul] using h

theorem eta_square_factor_mul (A B : SL(2, ℤ)) :
    etaSquareFactor (A * B) = etaSquareFactor A * etaSquareFactor B := by
  let z := UpperHalfPlane.I
  have hAB := eta_square_transform (A * B) z
  have hA := eta_square_transform A (B • z)
  have hB := eta_square_transform B z
  rw [mul_smul, hA, hB, denom_cocycle_sl A B z] at hAB
  have nonzero :
      (denom (A : GL (Fin 2) ℝ) (↑(B • z) : ℂ) *
        denom (B : GL (Fin 2) ℝ) z) * etaSquare z ≠ 0 := by
    exact mul_ne_zero
      (mul_ne_zero (denom_ne_zero _ _) (denom_ne_zero _ _))
      (eta_square_nonzero z)
  have equal : etaSquareFactor (A * B) *
      ((denom (A : GL (Fin 2) ℝ) (↑(B • z) : ℂ) *
        denom (B : GL (Fin 2) ℝ) z) * etaSquare z) =
      (etaSquareFactor A * etaSquareFactor B) *
        ((denom (A : GL (Fin 2) ℝ) (↑(B • z) : ℂ) *
          denom (B : GL (Fin 2) ℝ) z) * etaSquare z) := by
    calc
      _ = etaSquareFactor A *
          denom (A : GL (Fin 2) ℝ) (↑(B • z) : ℂ) *
            (etaSquareFactor B *
              denom (B : GL (Fin 2) ℝ) z * etaSquare z) := by
            simpa only [mul_assoc] using hAB.symm
      _ = _ := by ring
  exact mul_right_cancel₀ nonzero equal

theorem eta_square_factor_one : etaSquareFactor (1 : SL(2, ℤ)) = 1 := by
  unfold etaSquareFactor factor
  simp [eta_square_nonzero, UpperHalfPlane.denom]

/-- The square of Dedekind eta has an honest integer-weight character of
`SL₂(ℤ)`; the half-integral eta multiplier itself has a cocycle instead. -/
noncomputable def etaSquareCharacter : SL(2, ℤ) →* ℂ where
  toFun := etaSquareFactor
  map_one' := eta_square_factor_one
  map_mul' := eta_square_factor_mul

theorem eta_square_character_pow_twelve (A : SL(2, ℤ)) :
    (etaSquareCharacter A)^12 = 1 :=
  factor_pow_twelve A UpperHalfPlane.I

theorem eta_square_character_T :
    etaSquareCharacter ModularGroup.T =
      (Complex.exp (2 * Real.pi * Complex.I / 24))^2 := by
  change factor ModularGroup.T UpperHalfPlane.I = _
  unfold factor etaSquare
  rw [UpperHalfPlane.modular_T_smul]
  simp only [UpperHalfPlane.coe_vadd]
  have shifted := SEAEtaTranslation.eta_nat_shift
    (UpperHalfPlane.I : ℂ) 1
  have shifted' : ModularForm.eta ((1 : ℂ) + (UpperHalfPlane.I : ℂ)) =
      Complex.exp (2 * Real.pi * Complex.I / 24) *
        ModularForm.eta (UpperHalfPlane.I : ℂ) := by
    simpa [add_comm] using shifted
  simp only [Complex.ofReal_one] at ⊢
  rw [shifted']
  have denomT :
      denom (ModularGroup.T : GL (Fin 2) ℝ) UpperHalfPlane.I = 1 := by
    change (((ModularGroup.T 1 0 : ℤ) : ℝ) : ℂ) *
        (UpperHalfPlane.I : ℂ) +
          (((ModularGroup.T 1 1 : ℤ) : ℝ) : ℂ) = 1
    simp [ModularGroup.T]
  rw [denomT]
  rw [mul_pow]
  have etaNonzero : (ModularForm.eta (UpperHalfPlane.I : ℂ))^2 ≠ 0 :=
    pow_ne_zero _ (ModularForm.eta_ne_zero UpperHalfPlane.I.2)
  calc
    _ = (Complex.exp (2 * Real.pi * Complex.I / 24))^2 *
        ((ModularForm.eta (UpperHalfPlane.I : ℂ))^2 /
          (ModularForm.eta (UpperHalfPlane.I : ℂ))^2) := by ring
    _ = _ := by rw [div_self etaNonzero, mul_one]

theorem eta_square_character_S :
    etaSquareCharacter ModularGroup.S = -Complex.I := by
  change factor ModularGroup.S UpperHalfPlane.I = -Complex.I
  have fixed : ModularGroup.S • UpperHalfPlane.I = UpperHalfPlane.I := by
    apply UpperHalfPlane.ext
    rw [UpperHalfPlane.modular_S_smul]
    simp
  have denomS :
      denom (ModularGroup.S : GL (Fin 2) ℝ) UpperHalfPlane.I = Complex.I := by
    change (((ModularGroup.S 1 0 : ℤ) : ℝ) : ℂ) *
        (UpperHalfPlane.I : ℂ) +
          (((ModularGroup.S 1 1 : ℤ) : ℝ) : ℂ) = Complex.I
    simp [ModularGroup.S]
  simp only [factor, fixed, denomS]
  have etaNonzero := eta_square_nonzero UpperHalfPlane.I
  field_simp [etaNonzero]
  simp

end Cryptopals.SEAEtaMultiplierSquare
