import SEACompiledCyclicKernel59

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! The complete generic recovery witness is exactly the native proposal's
inverse acceptance domain: all kernel-loop numeric inverses already follow
from the localized coefficient map. No extra recovery-success premise is
needed to obtain the genuine cyclic kernel. -/
namespace Cryptopals.SEACompiledRecoveryAcceptance59

open Polynomial SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59
open SEAEtaRationalPolynomial59 SEAElkiesProposalProgram59 SEAElkiesProposalGuards59
open SEACompiledCanonicalKernel59 SEACompiledDivisionTransfer59 SEACompiledSourceCurve59
open SEACompiledCyclicKernel59

theorem compiled_b_supplies_inputs {A R F : Type*} [CommRing A] [CommRing R] [Field F]
    (coefficients : A →+* R) (evaluate : R →+* F) (P : MvPolynomial (Fin 2) A)
    (ell s : ℕ) (a b g : Expr R)
    (accepted : Good evaluate (genericProposal (expressionArithmetic coefficients P) ell s a b g).b) :
    Good evaluate a ∧ Good evaluate b ∧
      Good evaluate (genericProposal (expressionArithmetic coefficients P) ell s a b g).a ∧
      Good evaluate (genericProposal (expressionArithmetic coefficients P) ell s a b g).coordinateSum := by
  let E := stages (expressionArithmetic coefficients P) ell s a b g
  change Good evaluate ((-2*power (natural ell) 6)*E.e6L) at accepted
  have sixGood := ((good_times evaluate _ _).mp accepted).2
  change Good evaluate ((-E.e4L*E.jLDot)/E.jL) at sixGood
  have fourthGood := (good_negative evaluate _).mp
    (((good_times evaluate _ _).mp (((good_divide evaluate _ _).mp sixGood).1)).1)
  have fourthParts : Good evaluate
      (E.e4-E.e2*(12*E.e0Dot/E.e0+6*E.e4*E.e4/E.e6-4*E.e6/E.e4)+E.e2*E.e2) :=
    ((good_divide evaluate _ _).mp fourthGood).1
  have subtractGood := ((good_plus evaluate _ _).mp fourthParts).1
  have subtractParts := (good_minus evaluate _ _).mp subtractGood
  have fourGood := subtractParts.1
  have productParts := (good_times evaluate _ _).mp subtractParts.2
  have differenceGood := productParts.1
  have bracketParts := (good_minus evaluate _ _).mp productParts.2
  have sixValueGood := ((good_times evaluate _ _).mp (((good_divide evaluate _ _).mp bracketParts.2).1)).2
  change Good evaluate (-a/natural 3) at fourGood
  change Good evaluate (-b/natural 2) at sixValueGood
  have aGood := (good_negative evaluate _).mp (((good_divide evaluate _ _).mp fourGood).1)
  have bParts := (good_divide evaluate _ _).mp sixValueGood
  have bGood := (good_negative evaluate _).mp bParts.1
  have twoNZ := bParts.2.2
  refine ⟨aGood, bGood, ?_, ?_⟩
  · change Good evaluate ((-3*power (natural ell) 4)*E.e4L)
    apply (good_times evaluate _ _).mpr
    refine ⟨(good_times evaluate _ _).mpr ⟨?_, ?_⟩, fourthGood⟩
    · exact (good_negative evaluate _).mpr (good_natural evaluate 3)
    · exact good_power evaluate _ 4 (good_natural evaluate ell)
  · change Good evaluate ((-natural ell*E.e2)/natural 2)
    exact (good_divide evaluate _ _).mpr
      ⟨(good_times evaluate _ _).mpr
        ⟨(good_negative evaluate _).mpr (good_natural evaluate ell), differenceGood⟩,
        good_natural evaluate 2, twoNZ⟩

noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

theorem recovery_iff_branch {F : Type*} [Field F] (ell terms : ℕ) (large : 2<ell)
    (f : Coefficients ell →+* F) (x y : F) :
    Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) (recoveryWitness ell terms) ↔
      Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) (branchWitness ell terms) := by
  let h : SourceRing ell →+* F := Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x
  constructor
  · intro good
    exact ((recovery_witness_good_iff ell terms h).mp good).1
  · intro branch
    obtain ⟨aGood, bGood, targetGood, sumGood⟩ := compiled_b_supplies_inputs (liftCoefficients ell) h
      (SEACompiledCanonicalKernel59.relation ell terms) ell (SEAEtaParameters.sourceS ell)
      (sourceAExpression ell) (sourceBExpression ell) (etaArgument ell) branch
    apply (recovery_witness_good_iff ell terms h).mpr
    refine ⟨branch, aGood, bGood, ?_⟩
    intro i
    apply good_kernel_from_proposal _ _ _ _ _ _ _ (by omega) _ _ _ aGood bGood
      ⟨targetGood, branch, sumGood⟩
    intro k positive within
    exact mapped_small_integer_nonzero ell f k positive (by omega)

theorem accepted_generic_kernel_is_cyclic {F : Type} [Field F] [DecidableEq F] [IsAlgClosed F]
    (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell) (f : Coefficients ell →+* F)
    (x y : F) (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x) (branchWitness ell terms)) :
    ∃ P : (QuadraticTwistCount.shortCurve (canonicalA y) (canonicalB y)).Point, addOrderOf P=ell ∧
      specializedKernel ell terms f x y=
        SEAElkiesCyclicKernel.cyclicKernel WeierstrassCurve.Affine.Point.xCoord P ((ell-1)/2) := by
  exact specialized_kernel_is_cyclic zeta ell terms primitive large f x y root
    ((recovery_iff_branch ell terms large f x y).mpr accepted)

end Cryptopals.SEACompiledRecoveryAcceptance59
