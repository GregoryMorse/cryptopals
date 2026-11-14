import CurveAtkinParentInputPrices

set_option autoImplicit false
set_option Elab.async false

/-! Complete classical trace-visit envelopes. Signed Frobenius rejection,
point scalar multiplication, every candidate/sign comparison, list finish
and all unit-cache queries are charged before retry-tree composition. -/
namespace Cryptopals.CurveClassicalTraceInputPrices

open SchoofPointRuntime

def frobeniusPrice (height width exponent : Nat) : Nat :=
  CurveReductionInputPrices.reductionPrice height width+4*CurveFrobeniusInputPrices.scalarPowerPrice height width exponent+
    CurveReductionInputPrices.productPrice height width+2*CurveFrobeniusInputPrices.projectionPrice height width+
    SchoofFrobeniusWork.scalarBudget exponent+14

theorem frobenius_bound (bits degree width exponent bitsCap widthCap exponentCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) (steps : exponent ≤ exponentCap) :
    SchoofFrobeniusWork.budget bits degree width exponent ≤ frobeniusPrice bitsCap widthCap exponentCap := by
  have reduced := CurveReductionInputPrices.reduction_bound bits degree width bitsCap widthCap height modulus length
  have powered := CurveFrobeniusInputPrices.scalar_power_bound bits degree width exponent bitsCap widthCap exponentCap height modulus length steps
  have product := CurveReductionInputPrices.product_bound bits degree width bitsCap widthCap height modulus length
  have projected := CurveFrobeniusInputPrices.projection_bound bits degree width bitsCap widthCap height modulus length
  have scalar : SchoofFrobeniusWork.scalarBudget exponent ≤ SchoofFrobeniusWork.scalarBudget exponentCap := by
    unfold SchoofFrobeniusWork.scalarBudget
    gcongr
  unfold SchoofFrobeniusWork.budget frobeniusPrice
  omega

def signedFrobeniusPrice (height width exponent : Nat) : Nat :=
  max (frobeniusPrice height width exponent)
    (CurveReductionInputPrices.reductionPrice height width+(exponent+3)^2+(exponent+1)^2+5)

theorem signed_frobenius_bound (bits degree width exponent bitsCap widthCap exponentCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) (steps : exponent ≤ exponentCap) :
    SchoofSignedFrobeniusEntryWork.budget bits degree width exponent ≤ signedFrobeniusPrice bitsCap widthCap exponentCap := by
  have accepted := frobenius_bound bits degree width exponent bitsCap widthCap exponentCap height modulus length steps
  have reduced := CurveReductionInputPrices.reduction_bound bits degree width bitsCap widthCap height modulus length
  have rejected : SchoofSignedFrobeniusEntryWork.rejectionBudget bits degree width exponent ≤
      CurveReductionInputPrices.reductionPrice bitsCap widthCap+(exponentCap+3)^2+(exponentCap+1)^2+5 := by
    unfold SchoofSignedFrobeniusEntryWork.rejectionBudget
    gcongr
  exact max_le_max accepted rejected

def scalarPrice (height width exponent : Nat) : Nat :=
  16+(19+exponent*(CurvePointInputPrices.hostAddPrice height width+CurvePointInputPrices.doublePrice height width+2*exponent+12))+1

variable {p height width : Nat}

theorem scalar_bound (ctx : Context p height width) (scalar heightCap widthCap exponent : Nat)
    (h : height ≤ heightCap) (w : width ≤ widthCap) (steps : scalar.size ≤ exponent) :
    SchoofPointScalarWork.scaleBudget ctx scalar ≤ scalarPrice heightCap widthCap exponent := by
  have added := CurvePointInputPrices.host_add_bound ctx heightCap widthCap h w
  have doubled := CurvePointInputPrices.double_bound ctx heightCap widthCap h w
  unfold SchoofPointScalarWork.scaleBudget SchoofPointScalarWork.loopBudget scalarPrice
  gcongr

def scanPrice (height width level : Nat) : Nat :=
  SchoofPointScanWork.loopFee level+SchoofPointScanWork.finishBudget level+1+
    level*(CurvePointInputPrices.samePrice height width+CurvePointInputPrices.hostAddPrice height width+4*level.size+24)

theorem scan_bound (ctx : Context p height width) (ell remaining heightCap widthCap level : Nat)
    (h : height ≤ heightCap) (w : width ≤ widthCap) (selected : ell ≤ level) (rows : remaining ≤ level) :
    SchoofPointScanWork.scanBudget ctx ell remaining ≤ scanPrice heightCap widthCap level := by
  have added := CurvePointInputPrices.host_add_bound ctx heightCap widthCap h w
  have compared := CurvePointInputPrices.equality_bound ctx heightCap widthCap h w
  have indices := Nat.size_le_size selected
  unfold SchoofPointScanWork.scanBudget scanPrice SchoofPointScanWork.loopFee SchoofPointScanWork.finishBudget
  gcongr

def scanBodyPrice (height width level : Nat) : Nat := 24+(scanPrice height width level+(level.size+6)+1)+1

theorem scan_body_bound (ctx : Context p height width) (ell heightCap widthCap level : Nat)
    (h : height ≤ heightCap) (w : width ≤ widthCap) (selected : ell ≤ level) :
    SchoofPreparedTraceBody.scanBudget ctx ell ≤ scanBodyPrice heightCap widthCap level := by
  have scan := scan_bound ctx ell ell heightCap widthCap level h w selected selected
  have indices := Nat.size_le_size selected
  unfold SchoofPreparedTraceBody.scanBudget scanBodyPrice
  omega

def bodyPrice (height width level : Nat) : Nat :=
  SchoofPreparedTraceBody.remainderBudget height level.size+
    (scalarPrice height width height+(CurvePointInputPrices.hostAddPrice height width+scanBodyPrice height width level+1)+1)+1

theorem body_bound (ctx : Context p height width) (field ell fieldBits indexBits heightCap widthCap level : Nat)
    (h : height ≤ heightCap) (w : width ≤ widthCap) (selected : ell ≤ level)
    (fieldHeight : field.size ≤ heightCap) (fieldOperand : fieldBits ≤ heightCap) (indexOperand : indexBits ≤ level.size) :
    SchoofPreparedTraceBody.budget ctx field ell fieldBits indexBits ≤ bodyPrice heightCap widthCap level := by
  have exponent : (field%ell).size ≤ heightCap := (Nat.size_le_size (Nat.mod_le _ _)).trans fieldHeight
  have scalar := scalar_bound ctx (field%ell) heightCap widthCap heightCap h w exponent
  have added := CurvePointInputPrices.host_add_bound ctx heightCap widthCap h w
  have scanned := scan_body_bound ctx ell heightCap widthCap level h w selected
  have remainder : SchoofPreparedTraceBody.remainderBudget fieldBits indexBits ≤ SchoofPreparedTraceBody.remainderBudget heightCap level.size := by
    unfold SchoofPreparedTraceBody.remainderBudget
    gcongr
  unfold SchoofPreparedTraceBody.budget bodyPrice
  omega

def readPrice (height width level : Nat) : Nat :=
  2*CurveReductionInputPrices.reductionPrice height width+20+
    (signedFrobeniusPrice height width height+(bodyPrice height width level+9)+1)+1

theorem read_bound (ctx : Context p height width) (field : Int) (ell fieldBits indexBits heightCap widthCap level : Nat)
    (h : height ≤ heightCap) (w : width ≤ widthCap) (selected : ell ≤ level)
    (fieldHeight : field.toNat.size ≤ heightCap) (fieldOperand : fieldBits ≤ heightCap) (indexOperand : indexBits ≤ level.size) :
    SchoofPreparedAttemptWork.readBudget ctx field ell fieldBits indexBits ≤ readPrice heightCap widthCap level := by
  have read := CurveReductionInputPrices.reduction_bound height ctx.initial.length width heightCap widthCap h (ctx.degreeBound.trans w) w
  have frobenius := signed_frobenius_bound height ctx.initial.length width fieldBits heightCap widthCap heightCap
    h (ctx.degreeBound.trans w) w fieldOperand
  have body := body_bound ctx field.toNat ell fieldBits indexBits heightCap widthCap level h w selected fieldHeight fieldOperand indexOperand
  unfold SchoofPreparedAttemptWork.readBudget SchoofPreparedPointReads.budget SchoofPreparedAttemptWork.afterBudget readPrice
  omega

def queryCap (height level : Nat) : Nat := 8*height+6+10*level

theorem queries_bound (field ell heightCap level : Nat) (fieldHeight : field.size ≤ heightCap) (selected : ell ≤ level) :
    SchoofPointTraceWork.traceQueries field ell ≤ queryCap heightCap level := by
  have exponent : (field%ell).size ≤ heightCap := (Nat.size_le_size (Nat.mod_le _ _)).trans fieldHeight
  unfold SchoofPointTraceWork.traceQueries SchoofPointScanWork.queries queryCap
  omega

def freshPrice (height width level : Nat) : Nat :=
  readPrice height width level+queryCap height level*CurveQuotientQueryInputPrices.queryPrice height width (queryCap height level)

theorem fresh_bound (ctx : Context p height width) (input : SchoofRetainedAttemptWork.Inputs ctx) (heightCap widthCap level : Nat)
    (h : height ≤ heightCap) (w : width ≤ widthCap) (selected : input.ell ≤ level)
    (fieldHeight : input.field.toNat.size ≤ heightCap) (fieldOperand : input.fieldBits ≤ heightCap) (indexOperand : input.indexBits ≤ level.size) :
    SchoofRetainedAttemptWork.freshBudget ctx input ≤ freshPrice heightCap widthCap level := by
  have read := read_bound ctx input.field input.ell input.fieldBits input.indexBits heightCap widthCap level
    h w selected fieldHeight fieldOperand indexOperand
  have count := queries_bound input.field.toNat input.ell heightCap level fieldHeight selected
  have queried := CurveQuotientQueryInputPrices.context_query_bound ctx (SchoofRetainedAttemptWork.queries ctx input)
    heightCap widthCap (queryCap heightCap level) h w count
  have total := Nat.mul_le_mul count queried
  unfold SchoofRetainedAttemptWork.freshBudget SchoofRetainedAttemptWork.arithmeticBudget
    SchoofRetainedAttemptWork.queries freshPrice at *
  omega

def checksPrice (height width : Nat) : Nat :=
  SchoofDerivativeWork.budget height width.size width+2*SchoofNormInverseWork.budget height width+18

theorem checks_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofOddTorsionChecksWork.budget ctx ≤ checksPrice heightCap widthCap := by
  have length := ctx.degreeBound.trans w
  have indices := Nat.size_le_size length
  have derivative : SchoofDerivativeWork.budget height ctx.initial.length.size ctx.initial.length ≤
      SchoofDerivativeWork.budget heightCap widthCap.size widthCap := by
    unfold SchoofDerivativeWork.budget
    gcongr
  have inverse := CurveQuotientQueryInputPrices.norm_inverse_mono height ctx.initial.length heightCap widthCap h length
  unfold SchoofOddTorsionChecksWork.budget checksPrice
  omega

end Cryptopals.CurveClassicalTraceInputPrices
