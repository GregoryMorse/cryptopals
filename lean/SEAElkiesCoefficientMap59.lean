import SEAElkiesProposalGuards59

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! The guarded compiler and the analytic generated relation use the
same polynomial after coefficient specialization, including every order
of partial derivative, rather than merely having equal zero sets. -/
namespace Cryptopals.SEAElkiesCoefficientMap59

open MvPolynomial SEAElkiesProposalProgram59 SEAElkiesProposalGuards59
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59

variable {A R F : Type*} [CommRing A] [CommRing R] [Field F]

theorem iterated_partial_map (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A)
    (i : Fin 2) (n : ℕ) :
    (pderiv i)^[n] (MvPolynomial.map coefficients P) =
      MvPolynomial.map coefficients ((pderiv i)^[n] P) := by
  induction n with
  | zero => rfl
  | succ n ih => rw [Function.iterate_succ_apply', Function.iterate_succ_apply', ih, pderiv_map]

theorem field_arithmetic_mapped (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A) :
    fieldArithmetic coefficients P = fieldArithmetic (RingHom.id F) (MvPolynomial.map coefficients P) := by
  unfold fieldArithmetic
  congr 1
  funext x y dx dy
  rw [iterated_partial_map, iterated_partial_map]
  rw [MvPolynomial.eval₂_eq_eval_map]
  rfl

theorem compiled_proposal_mapped (coefficients : A →+* R) (evaluate : R →+* F)
    (P : MvPolynomial (Fin 2) A) (ell s : ℕ) (a b g : Expr R) :
    (genericProposal (expressionArithmetic coefficients P) ell s a b g).map (value evaluate) =
      genericProposal (fieldArithmetic (RingHom.id F) (MvPolynomial.map (evaluate.comp coefficients) P))
        ell s (value evaluate a) (value evaluate b) (value evaluate g) := by
  rw [value_generic_proposal, field_arithmetic_mapped]

theorem compiled_guards_mapped (coefficients : A →+* R) (evaluate : R →+* F)
    (P : MvPolynomial (Fin 2) A) (ell s : ℕ) (a b g : Expr R)
    (good : Good evaluate (genericProposal (expressionArithmetic coefficients P) ell s a b g).b) :
    Guards (stages (fieldArithmetic (RingHom.id F) (MvPolynomial.map (evaluate.comp coefficients) P))
      ell s (value evaluate a) (value evaluate b) (value evaluate g)) (value evaluate g) := by
  rw [← field_arithmetic_mapped]
  exact compiled_b_implies_native_guards coefficients evaluate P ell s a b g good

end Cryptopals.SEAElkiesCoefficientMap59
