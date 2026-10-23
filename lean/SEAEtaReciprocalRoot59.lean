import SEAEtaGeneratedRelation59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The reciprocal eta value is a conjugate on the actual target
parameter, including the ordinary/exceptional interchange. This retains
the eta value itself, rather than just its discriminant power. -/
namespace Cryptopals.SEAEtaReciprocalRoot59

open Complex UpperHalfPlane SEAEtaLogDerivative59 SEAEtaModularDerivatives59
open SEAEtaPartialCalculus59

noncomputable def targetParameter (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : UpperHalfPlane) : UpperHalfPlane :=
  match index with
  | none => ⟨(ell : ℂ) * z, SEAEtaFricke.scaled_upper z ell (NeZero.pos ell) z.2⟩
  | some r => ⟨((z : ℂ) + r.val) / ell, by
      have positive : (0 : ℝ) < ell := by exact_mod_cast NeZero.pos ell
      simpa using div_pos z.coe_im_pos positive⟩

def dualIndex (ell : Nat) [NeZero ell] (index : Option (Fin ell)) : Option (Fin ell) :=
  match index with
  | none => some 0
  | some _ => none

noncomputable def reciprocal (ell : Nat) (index : Option (Fin ell)) (z : ℂ) : ℂ :=
  (ell : ℂ) ^ SEAEtaParameters.sourceS ell / complexConjugate ell index z

theorem reciprocal_eq_target_conjugate (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : UpperHalfPlane) :
    reciprocal ell index z =
      complexConjugate ell (dualIndex ell index) (targetParameter ell index z) := by
  have levelNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  have sourceEta := ModularForm.eta_ne_zero z.2
  have scaledEta := ModularForm.eta_ne_zero
    (SEAEtaFricke.scaled_upper z ell (NeZero.pos ell) z.2)
  cases index with
  | none =>
    have affine : (1 / (ell : ℂ)) * ((ell : ℂ) * z) + (0 : ℂ) / ell = z := by
      field_simp
      ring
    simp only [reciprocal, complexConjugate, dualIndex, targetParameter,
      ordinaryEta, exceptionalEta, affineEtaRatio, Fin.val_zero, Nat.cast_zero,
      affine, one_mul, add_zero, div_pow]
    field_simp [levelNonzero, sourceEta, scaledEta]
  | some r =>
    have numerator : (1 / (ell : ℂ)) * (z : ℂ) + (r.val : ℂ) / ell =
        ((z : ℂ) + r.val) / ell := by ring
    have scaled : (ell : ℂ) * (((z : ℂ) + r.val) / ell) = (z : ℂ) + r.val := by
      field_simp
    have ordinaryEtaNonzero := ModularForm.eta_ne_zero (targetParameter ell (some r) z).2
    have shiftedEtaNonzero : ModularForm.eta ((z : ℂ) + r.val) ≠ 0 := by
      apply ModularForm.eta_ne_zero
      simpa using z.2
    simp only [reciprocal, complexConjugate, dualIndex, targetParameter,
      ordinaryEta, exceptionalEta, affineEtaRatio, numerator,
      one_mul, add_zero, scaled, div_pow]
    field_simp [levelNonzero, ordinaryEtaNonzero, shiftedEtaNonzero]

theorem reciprocal_is_generated_root (zeta : ℂˣ) (ell verificationTerms : Nat)
    [NeZero ell] (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane) :
    value (SEAEtaGeneratedRelation59.relation zeta ell verificationTerms)
      (reciprocal ell index z) (jFunction (targetParameter ell index z)) = 0 := by
  rw [reciprocal_eq_target_conjugate]
  exact SEAEtaGeneratedRelation59.actual_conjugate_is_generated_root
    zeta ell verificationTerms prime primitive (dualIndex ell index)
    (targetParameter ell index z)

end Cryptopals.SEAEtaReciprocalRoot59
