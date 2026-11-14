import CurveClassicalRetryInputPrices

set_option autoImplicit false
set_option Elab.async false

/-! Full per-auxiliary original-input prices: classical two/odd residues,
fresh independent certification, and the actual all-outcome observation
step. Original curve guards and all discarded fast/exact work stay paid. -/
namespace Cryptopals.CurveObservationInputPrices

theorem two_gcd_mono (height cap : Nat) (h : height ≤ cap) :
    SchoofTwoResidueWork.gcdBudget height ≤ SchoofTwoResidueWork.gcdBudget cap := by
  have divided := CurveQuotientQueryInputPrices.euclid_division_mono height 5 cap 5 h (Nat.le_refl _)
  have inverse := CurveResiduePolynomialPrices.inverse_mono height cap h
  have multiplied := CurveResiduePolynomialPrices.multiplication_mono height 5 cap 5 h (Nat.le_refl _)
  unfold SchoofTwoResidueWork.gcdBudget
  omega

def twoPrice (height : Nat) : Nat :=
  SchoofTwoCubicWork.inputBudget height height+CurveResiduePolynomialPrices.powerPrice height 3 height+
    SchoofDivisionPrimitiveWork.differenceBudget height 3+SchoofTwoResidueWork.gcdBudget height+41

theorem two_bound (height cap : Nat) (h : height ≤ cap) :
    SchoofTwoResidueWork.budget height height ≤ twoPrice cap := by
  have normalized := CurveDivisionInputPrices.normalize_mono (height+1) height 4 (cap+1) cap 4 (by omega) h (Nat.le_refl _)
  have input : SchoofTwoCubicWork.inputBudget height height ≤ SchoofTwoCubicWork.inputBudget cap cap := by
    unfold SchoofTwoCubicWork.inputBudget
    gcongr
  have powered := CurveResiduePolynomialPrices.reference_power_bound height 3 3 height cap 3 cap h (by omega) (Nat.le_refl _) h
  have difference := CurveDivisionInputPrices.difference_mono height 3 cap 3 h (Nat.le_refl _)
  have gcd := two_gcd_mono height cap h
  unfold SchoofTwoResidueWork.budget SchoofTwoCubicWork.powerBudget twoPrice
  omega

def counterPrice (height level : Nat) : Nat := max (twoPrice height) (CurveClassicalRetryInputPrices.residuePrice height level)

theorem counter_bound {p height : Nat} [Fact (Nat.Prime p)] (curve : SchoofFreshResidueCollection.Curve p height)
    [(QuadraticTwistCount.shortCurve (curve.a : ZMod p) (curve.b : ZMod p)).IsElliptic]
    (step : SchoofCounterResidueWork.Step p) (heightCap level : Nat) (h : height ≤ heightCap)
    (selected : SchoofCounterResidueWork.ell step ≤ level) :
    SchoofCounterResidueWork.budget curve step ≤ counterPrice heightCap level := by
  cases step with
  | two => exact (two_bound height heightCap h).trans (Nat.le_max_left _ _)
  | odd auxiliary =>
      exact (CurveClassicalRetryInputPrices.residue_bound (SchoofFreshResidueCollection.parameters curve auxiliary)
        heightCap level h selected).trans (Nat.le_max_right _ _)

theorem counter_complete_cost {p height : Nat} [Fact (Nat.Prime p)] (curve : SchoofFreshResidueCollection.Curve p height)
    [(QuadraticTwistCount.shortCurve (curve.a : ZMod p) (curve.b : ZMod p)).IsElliptic]
    (step : SchoofCounterResidueWork.Step p) (heightCap level : Nat) (h : height ≤ heightCap)
    (selected : SchoofCounterResidueWork.ell step ≤ level) :
    (SchoofCounterResidueWork.compute curve step).work+(SchoofCounterResidueWork.compute curve step).retained ≤ counterPrice heightCap level :=
  (SchoofCounterResidueWork.complete_cost curve step).trans (counter_bound curve step heightCap level h selected)

theorem certification_mono (ell input count level inputCap countCap : Nat)
    (selected : ell ≤ level) (raw : input ≤ inputCap) (length : count ≤ countCap) :
    SEAObservationCertificationWork.budget ell input count ≤ SEAObservationCertificationWork.budget level inputCap countCap := by
  have indices := Nat.size_le_size selected
  unfold SEAObservationCertificationWork.budget SEAObservationMembershipWork.budget
    SEAObservationMembershipWork.scanBudget SEAObservationMembershipWork.rowBudget
    SEAObservationCanonicalWork.budget SEAObservationCanonicalWork.normalizationBudget
    SEAObservationDedupWork.budget SEAObservationDedupWork.loopBudget SEAObservationDedupWork.rowBudget
    SEAObservationDedupWork.comparisonBudget SEAFieldScalarWork.normalizeBudget
  gcongr

theorem exact_certification_bound (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (accepted : (SEAObservationCurveEntry.compute host p a b).accepted=true) (step : SchoofPrimeResidue.Auxiliary p)
    (input count level inputCap countCap : Nat) (selected : step.ell ≤ level) (raw : input ≤ inputCap) (length : count ≤ countCap) :
    SEAObservationExactCertificationWork.budget host p a b accepted step input count ≤
      CurveClassicalRetryInputPrices.residuePrice (SEAObservationCurveEntry.height p a b) level+
        SEAObservationCertificationWork.budget level (max level.size inputCap) countCap+2 := by
  have fresh := CurveClassicalRetryInputPrices.original_fresh_bound host p a b accepted step level selected
  have indices := Nat.size_le_size selected
  have certified := certification_mono step.ell (max step.ell.size input) count level (max level.size inputCap) countCap
    selected (max_le_max indices raw) length
  unfold SEAObservationExactCertificationWork.budget
  omega

noncomputable def stepPrice (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (level verification : Nat) : Nat :=
  CurveAtkinParentInputPrices.fastPrice host p a b level verification+
    CurveClassicalRetryInputPrices.residuePrice (SEAObservationCurveEntry.height p a b) level+
    SEAObservationCertificationWork.budget level level.size level+8

theorem step_bound {p : Nat} [Fact (Nat.Prime p)] (config : SEAObservationStepContext.Configuration p)
    (step : SchoofPrimeResidue.Auxiliary p) (level : Nat) (selected : step.ell ≤ level) :
    SEAObservationStepWork.budget config step ≤ stepPrice config.csharp p config.a config.b level config.verification := by
  have positive := SEAObservationStepContext.auxiliary_positive step
  have fast := CurveAtkinParentInputPrices.fast_bound config.csharp p step.ell level config.verification config.a config.b
    config.integerRelation config.route positive selected
  have exactCost := CurveClassicalRetryInputPrices.original_fresh_bound config.csharp p config.a config.b config.accepted step level selected
  have certification := certification_mono step.ell step.ell.size step.ell level level.size level selected (Nat.size_le_size selected) selected
  unfold SEAObservationStepWork.budget stepPrice SEAObservationStepContext.fastBudget SEAObservationStepContext.exactBudget
    SEAObservationStepContext.certificationBudget
  omega

theorem step_complete_cost {p : Nat} [Fact (Nat.Prime p)] (config : SEAObservationStepContext.Configuration p)
    (step : SchoofPrimeResidue.Auxiliary p) (ordinary : Bool) (level : Nat) (selected : step.ell ≤ level) :
    (SEAObservationStepProgram.compute config step ordinary).work+(SEAObservationStepProgram.compute config step ordinary).retained ≤
      stepPrice config.csharp p config.a config.b level config.verification :=
  (SEAObservationStepWork.complete_cost config step ordinary).trans (step_bound config step level selected)

theorem selected_step_bound {p : Nat} [Fact (Nat.Prime p)]
    (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (room : config.csharp = true → 4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647) :
    SEAObservationStepWork.budget config step ≤
      stepPrice config.csharp p config.a config.b (CurveAuxiliarySharpProduct.bound p) config.verification :=
  step_bound config step _ (CurveAuxiliarySharpGenerated.sea_bound config room step member)

end Cryptopals.CurveObservationInputPrices
