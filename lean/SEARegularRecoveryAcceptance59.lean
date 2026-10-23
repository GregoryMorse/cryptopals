import SEARegularCompiledKernel59

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! Every integration guard follows from the accepted regular target
program and the localized small-integer units. This retains all inverse
checks, including those in derivative cells whose final value cancels. -/
namespace Cryptopals.SEARegularRecoveryAcceptance59

open Polynomial
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59
open SEAEtaRationalPolynomial59 SEAEtaRationalDirection59 SEAEtaRegularProgram59
open SEARegularCompiledKernel59 SEAEtaLocalizedNorm59

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

theorem branch_supplies_inputs {F : Type*} [Field F] (ell terms : Nat)
    (f : SourceRing ell →+* F) (ellNZ : (ell:F)≠0) (twoNZ : (2:F)≠0)
    (accepted : Good f (branchWitness ell terms)) :
    Good f (sourceA ell) ∧ Good f (sourceB ell) ∧
      Good f (targetA (relation ell terms) ell (SEAEtaParameters.sourceS ell)) ∧
      Good f (targetB (relation ell terms) ell (SEAEtaParameters.sourceS ell)) ∧
      Good f (coordinateSum (relation ell terms) ell (SEAEtaParameters.sourceS ell)) := by
  obtain ⟨_,etaGood,fourthGood⟩ := (branch_good_iff ell terms f).mp accepted
  let P := relation ell terms
  let s := SEAEtaParameters.sourceS ell
  have fourGood : Good f (four (A := Coefficients ell)) := by
    change Good f ((four+power (h P s) 2+natural 12*serreH P s)/power (natural ell) 2) at fourthGood
    exact ((good_plus f _ _).mp (((good_plus f _ _).mp (((good_divide f _ _).mp fourthGood).1)).1)).1
  have hGood : Good f (h P s) := by
    change Good f ((-natural s/natural 12*h P s)*SEAEtaRationalDirection59.eta) at etaGood
    exact ((good_times f _ _).mp (((good_times f _ _).mp etaGood).1)).2
  have derivativeGood : Good f (fourthDot P ell s) := by
    apply SEAFieldJet59.tangent_expression_good
    · exact direction_good_hom f _ _ etaGood ((good_negative f _).mpr (good_atom f _))
    · exact fourthGood
  have sixthGood : Good f (sixth P ell s) := by
    change Good f (((natural 3*four-natural 2-h P s)*fourth P ell s-natural 3*fourthDot P ell s)/natural ell)
    simp only [good_divide,good_minus,good_times,good_natural,value_natural,true_and,and_true]
    exact ⟨⟨⟨⟨fourGood,hGood⟩,fourthGood⟩,derivativeGood⟩,ellNZ⟩
  refine ⟨?_,?_,?_,?_,?_⟩
  · exact (good_times f _ _).mpr ⟨(good_negative f _).mpr (good_natural f _),fourGood⟩
  · exact (good_times f _ _).mpr ⟨(good_negative f _).mpr (good_natural f _),fourGood⟩
  · exact (good_times f _ _).mpr ⟨(good_times f _ _).mpr
      ⟨(good_negative f _).mpr (good_natural f _),good_power f _ _ (good_natural f _)⟩,fourthGood⟩
  · exact (good_times f _ _).mpr ⟨(good_times f _ _).mpr
      ⟨(good_negative f _).mpr (good_natural f _),good_power f _ _ (good_natural f _)⟩,sixthGood⟩
  · exact (good_divide f _ _).mpr ⟨(good_times f _ _).mpr
      ⟨(good_negative f _).mpr (good_natural f _),hGood⟩,good_natural f _,by simpa only [value_natural,Nat.cast_ofNat] using twoNZ⟩

end Cryptopals.SEARegularRecoveryAcceptance59
