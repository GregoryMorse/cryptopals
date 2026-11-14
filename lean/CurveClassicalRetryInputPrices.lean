import CurveClassicalTraceInputPrices

set_option autoImplicit false
set_option Elab.async false

/-! Complete classical retry-price substitution. The existing finite
degree/host cap is bounded through its source templates. The first visit
retains its once-only torsion checks, and all later split parents and
retained potentials remain included. -/
namespace Cryptopals.CurveClassicalRetryInputPrices

open SchoofPointRuntime

def parentPrice (height width level : Nat) : Nat :=
  CurveClassicalTraceInputPrices.freshPrice height width level+CurveRetrySplitInputPrices.splitPrice height width+
    SchoofRetryResultWork.controlBudget level.size

variable {p height width : Nat}

theorem parent_bound (origin ctx : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (heightCap widthCap level : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) (selected : input.ell ≤ level)
    (fieldHeight : input.field.toNat.size ≤ heightCap) (fieldOperand : input.fieldBits ≤ heightCap) (indexOperand : input.indexBits ≤ level.size)
    [Fact (Nat.Prime p)] :
    SchoofRetryUniformBudget.parentPrice origin input ctx ≤ parentPrice heightCap widthCap level := by
  have visit := CurveClassicalTraceInputPrices.fresh_bound ctx (SchoofRetainedRetryStep.rebase origin ctx input)
    heightCap widthCap level h w selected fieldHeight fieldOperand indexOperand
  have split := CurveRetrySplitInputPrices.split_envelope_bound origin ctx heightCap widthCap h w
  have control : SchoofRetryResultWork.controlBudget input.indexBits ≤ SchoofRetryResultWork.controlBudget level.size := by
    unfold SchoofRetryResultWork.controlBudget
    omega
  unfold SchoofRetryUniformBudget.parentPrice parentPrice
  omega

theorem uniform_bound (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (heightCap widthCap level : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) (selected : input.ell ≤ level)
    (fieldHeight : input.field.toNat.size ≤ heightCap) (fieldOperand : input.fieldBits ≤ heightCap) (indexOperand : input.indexBits ≤ level.size)
    [Fact (Nat.Prime p)] :
    SchoofRetryUniformBudget.uniformBudget origin input ≤ parentPrice heightCap widthCap level := by
  apply SchoofFiniteBudgetCap.cap_le origin (SchoofRetryUniformBudget.parentPrice origin input)
  intro host degree _
  exact parent_bound origin (SchoofFiniteBudgetCap.template origin host degree) input heightCap widthCap level
    h w selected fieldHeight fieldOperand indexOperand

def firstPrice (height width level : Nat) : Nat :=
  parentPrice height width level+CurveClassicalTraceInputPrices.checksPrice height width+10

theorem first_bound [Fact (Nat.Prime p)] (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : SchoofGeneratedRetryWork.Node p height width) (heightCap widthCap level : Nat)
    (h : height ≤ heightCap) (w : width ≤ widthCap) (selected : input.ell ≤ level)
    (fieldHeight : input.field.toNat.size ≤ heightCap) (fieldOperand : input.fieldBits ≤ heightCap) (indexOperand : input.indexBits ≤ level.size)
    :
    SchoofInitialRetryWork.firstPrice origin input node ≤ firstPrice heightCap widthCap level := by
  let ctx := node.val.context
  have read := CurveClassicalTraceInputPrices.read_bound ctx input.field input.ell input.fieldBits input.indexBits
    heightCap widthCap level h w selected fieldHeight fieldOperand indexOperand
  have checks := CurveClassicalTraceInputPrices.checks_bound ctx heightCap widthCap h w
  have count := CurveClassicalTraceInputPrices.queries_bound input.field.toNat input.ell heightCap level fieldHeight selected
  have queries := CurveQuotientQueryInputPrices.context_query_bound ctx (SchoofPointTraceWork.traceQueries input.field.toNat input.ell)
    heightCap widthCap (CurveClassicalTraceInputPrices.queryCap heightCap level) h w count
  have queryWork := Nat.mul_le_mul count queries
  have split := CurveRetrySplitInputPrices.split_envelope_bound origin ctx heightCap widthCap h w
  have control : SchoofRetryResultWork.controlBudget input.indexBits ≤ SchoofRetryResultWork.controlBudget level.size := by
    unfold SchoofRetryResultWork.controlBudget
    omega
  unfold SchoofInitialRetryWork.firstPrice SchoofInitialRetryStep.visitBudget SchoofVerifiedInitialAttemptWork.afterBudget
    SchoofVerifiedInitialAttemptWork.continuationBudget firstPrice parentPrice CurveClassicalTraceInputPrices.freshPrice
  dsimp only [ctx] at read checks queryWork split ⊢
  omega

def residuePrice (height level : Nat) : Nat :=
  let w := level^2+1
  CurveDivisionInputPrices.freshPrice height height level+CurvePreparedInputPrices.modulusPrice height w+
    CurvePreparedInputPrices.initialPrice height w+firstPrice height w level+4*level^2*parentPrice height w level+8

theorem residue_bound {p height : Nat} [Fact (Nat.Prime p)] (args : SchoofFreshPrimeContext.Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic]
    (heightCap level : Nat) (h : height ≤ heightCap) (selected : SchoofFreshPrimeContext.ell args ≤ level) :
    SchoofFreshOddResidueWork.budget args ≤ residuePrice heightCap level := by
  let ctx := SchoofFreshPrimeContext.context args
  let input := SchoofFreshPrimeContext.input args
  have square : (SchoofFreshPrimeContext.ell args)^2 ≤ level^2 := by gcongr
  have w : SchoofFreshPrimeContext.width args ≤ level^2+1 := by
    unfold SchoofFreshPrimeContext.width
    omega
  have selectedInput : input.ell ≤ level := selected
  have fieldHeight : input.field.toNat.size ≤ heightCap := (Nat.size_le.mpr args.within).trans h
  have fieldOperand : input.fieldBits ≤ heightCap := h
  have indexOperand : input.indexBits ≤ level.size := Nat.size_le_size selected
  have division := CurveDivisionInputPrices.fresh_bound args.csharp height height (SchoofFreshPrimeContext.ell args)
    heightCap heightCap level h h selected
  have modulus := CurvePreparedInputPrices.modulus_bound args.csharp height (SchoofFreshPrimeContext.width args) heightCap (level^2+1) h w
  have initial := CurvePreparedInputPrices.initial_bound ctx heightCap (level^2+1) h w
  have first := first_bound ctx input (SchoofFreshOddResidueWork.node args) heightCap (level^2+1) level
    h w selectedInput fieldHeight fieldOperand indexOperand
  have parents := uniform_bound ctx input heightCap (level^2+1) level h w selectedInput fieldHeight fieldOperand indexOperand
  have degree : ((SchoofFreshPrimeContext.ell args)^2-1)/2 ≤ level^2 :=
    (Nat.div_le_self _ _).trans ((Nat.sub_le _ _).trans square)
  have count : 4*(((SchoofFreshPrimeContext.ell args)^2-1)/2)-2 ≤ 4*level^2 := by omega
  have recursive := Nat.mul_le_mul count parents
  unfold SchoofFreshOddResidueWork.budget residuePrice
  dsimp only [ctx, input] at division modulus initial first recursive ⊢
  omega

theorem complete_cost {p height : Nat} [Fact (Nat.Prime p)] (args : SchoofFreshPrimeContext.Parameters p height)
    [(QuadraticTwistCount.shortCurve (args.a : ZMod p) (args.b : ZMod p)).IsElliptic]
    (heightCap level : Nat) (h : height ≤ heightCap) (selected : SchoofFreshPrimeContext.ell args ≤ level) :
    SchoofFreshOddResidueWork.cost args+
      SchoofPartialRetryWork.retained SchoofGeneratedRetryWork.nodePotential (SchoofFreshOddResidueWork.execute args).tree ≤
      residuePrice heightCap level :=
  (SchoofFreshOddResidueWork.complete_cost args).trans (residue_bound args heightCap level h selected)

theorem original_fresh_bound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (accepted : (SEAObservationCurveEntry.compute csharp p a b).accepted=true) (step : SchoofPrimeResidue.Auxiliary p)
    (level : Nat) (selected : step.ell ≤ level) :
    SEAObservationExactCertificationWork.freshBudget csharp p a b accepted step ≤
      residuePrice (SEAObservationCurveEntry.height p a b) level := by
  let curve := SEAObservationCurveEntry.freshCurve csharp p a b accepted
  let _ := SEAObservationCurveEntry.fresh_curve_isElliptic csharp p a b accepted
  change SchoofFreshOddResidueWork.budget (SchoofFreshResidueCollection.parameters curve step) ≤ _
  exact residue_bound _ _ level (Nat.le_refl _) selected

theorem original_fresh_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (accepted : (SEAObservationCurveEntry.compute csharp p a b).accepted=true) (step : SchoofPrimeResidue.Auxiliary p)
    (level : Nat) (selected : step.ell ≤ level) :
    (SEAObservationExactCertificationWork.fresh csharp p a b accepted step).work+
      (SEAObservationExactCertificationWork.fresh csharp p a b accepted step).retained ≤
      residuePrice (SEAObservationCurveEntry.height p a b) level :=
  (SEAObservationExactCertificationWork.fresh_complete_cost csharp p a b accepted step).trans
    (original_fresh_bound csharp p a b accepted step level selected)

end Cryptopals.CurveClassicalRetryInputPrices
