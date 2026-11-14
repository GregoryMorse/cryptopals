import CurvePointInputPrices
import SEAElkiesRetainedScanWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete signed half-scan prices. Kernel Horner rows, both signs,
append controls, continued point additions and the one retained image
are paid. Call and register bounds come from declared source envelopes;
no observed match history or successful eigenvalue is supplied. -/
namespace Cryptopals.CurveElkiesScanInputPrices

open SchoofPointRuntime

theorem counter_mono (bits cap : Nat) (within : bits ≤ cap) :
    SEAElkiesKernelRowWork.counterBudget bits ≤ SEAElkiesKernelRowWork.counterBudget cap := by
  unfold SEAElkiesKernelRowWork.counterBudget
  gcongr

theorem admin_mono (bits count bitsCap countCap : Nat) (height : bits ≤ bitsCap) (length : count ≤ countCap) :
    SEAElkiesKernelPointWork.adminBudget bits count ≤ SEAElkiesKernelPointWork.adminBudget bitsCap countCap := by
  unfold SEAElkiesKernelPointWork.adminBudget
  gcongr

theorem append_mono (bits count counter bitsCap countCap counterCap : Nat)
    (height : bits ≤ bitsCap) (length : count ≤ countCap) (indices : counter ≤ counterCap) :
    SEAElkiesSignedMatchesWork.appendBudget bits count counter ≤ SEAElkiesSignedMatchesWork.appendBudget bitsCap countCap counterCap := by
  unfold SEAElkiesSignedMatchesWork.appendBudget
  gcongr

theorem control_mono (bits cap : Nat) (within : bits ≤ cap) :
    SEAElkiesScanControl.controlBudget bits ≤ SEAElkiesScanControl.controlBudget cap := by
  unfold SEAElkiesScanControl.controlBudget
  gcongr

def rowPrice (height input counter width : Nat) : Nat :=
  2*CurveFrobeniusInputPrices.pairProductPrice height width+CurvePointInputPrices.scalePrice height input width+
    CurvePointInputPrices.addPrice height width+SEAElkiesKernelRowWork.counterBudget counter+8

def loopPrice (height input counter count width : Nat) : Nat :=
  count*(rowPrice height input counter width+1)+SEAElkiesKernelLoopWork.finalCost

def kernelPrice (height input degree width : Nat) : Nat :=
  CurveFrobeniusInputPrices.pairProductPrice height width+CurvePointInputPrices.scalePrice height input width+
    loopPrice height input (degree+1).size degree width+SEAElkiesKernelPointWork.adminBudget (degree+1).size degree+8

def negativePrice (height width bits count counter : Nat) : Nat :=
  CurvePointInputPrices.negPrice height width+CurvePointInputPrices.samePrice height width+
    SEAElkiesSignedMatchesWork.appendBudget bits count counter+(2*bits+1)^2+13

def comparisonsPrice (height width bits count counter : Nat) : Nat :=
  CurvePointInputPrices.samePrice height width+SEAElkiesSignedMatchesWork.appendBudget bits count counter+
    negativePrice height width bits (count+1) counter+6

def signedRowPrice (height input degree width bits count counter : Nat) : Nat :=
  kernelPrice height input degree width+SchoofUnitCacheLookupWork.equalityBudget height width+
    comparisonsPrice height width bits count counter+9

def uniformPrice (height input degree width bits count counter rows : Nat) : Nat :=
  SEAElkiesScanControl.controlBudget bits+5+rows*(signedRowPrice height input degree width bits count counter+
    CurvePointInputPrices.hostAddPrice height width+3*SEAElkiesScanControl.controlBudget bits+20)

def completePrice (height input degree width level : Nat) : Nat :=
  uniformPrice height input degree width level.size level level.size ((level-1)/2)+SEAElkiesScanSelection.selectionBudget level+1

def retainedPrice (height input degree width level : Nat) : Nat :=
  CurveFrobeniusInputPrices.seedImagePrice height width height+completePrice height input degree width level+4

def queryCap (level : Nat) : Nat := 14*level

variable {p height width : Nat} [Fact (Nat.Prime p)]

omit [Fact (Nat.Prime p)] in
theorem row_bound (ctx : Context p height width) (input counter heightCap inputCap counterCap widthCap : Nat)
    (h : height ≤ heightCap) (i : input ≤ inputCap) (c : counter ≤ counterCap) (w : width ≤ widthCap) :
    SEAElkiesKernelRowWork.budget ctx input counter ≤ rowPrice heightCap inputCap counterCap widthCap := by
  have multiplied := CurveFrobeniusInputPrices.pair_product_bound height ctx.initial.length width heightCap widthCap h (ctx.degreeBound.trans w) w
  have scaled := CurvePointInputPrices.scale_bound height input ctx.initial.length width heightCap inputCap widthCap h i (ctx.degreeBound.trans w) w
  have added := CurvePointInputPrices.add_bound height ctx.initial.length width heightCap widthCap h (ctx.degreeBound.trans w) w
  have control := counter_mono counter counterCap c
  unfold SEAElkiesKernelRowWork.budget rowPrice
  omega

omit [Fact (Nat.Prime p)] in
theorem loop_bound (ctx : Context p height width) (input counter count heightCap inputCap counterCap countCap widthCap : Nat)
    (h : height ≤ heightCap) (i : input ≤ inputCap) (c : counter ≤ counterCap) (n : count ≤ countCap) (w : width ≤ widthCap) :
    SEAElkiesKernelLoopWork.budget ctx input counter count ≤ loopPrice heightCap inputCap counterCap countCap widthCap := by
  have row := row_bound ctx input counter heightCap inputCap counterCap widthCap h i c w
  unfold SEAElkiesKernelLoopWork.budget loopPrice
  gcongr

omit [Fact (Nat.Prime p)] in
theorem kernel_bound (ctx : Context p height width) (low : List Int) (leading : Int) (heightCap inputCap degreeCap widthCap : Nat)
    (h : height ≤ heightCap) (i : SEAElkiesKernelPointWork.inputBits low leading ≤ inputCap)
    (n : low.length ≤ degreeCap) (w : width ≤ widthCap) :
    SEAElkiesKernelPointWork.budget ctx low leading ≤ kernelPrice heightCap inputCap degreeCap widthCap := by
  have indices : SEAElkiesKernelPointWork.counterBits low ≤ (degreeCap+1).size := Nat.size_le_size (by omega)
  have multiplied := CurveFrobeniusInputPrices.pair_product_bound height ctx.initial.length width heightCap widthCap h (ctx.degreeBound.trans w) w
  have scaled := CurvePointInputPrices.scale_bound height _ ctx.initial.length width heightCap inputCap widthCap h i (ctx.degreeBound.trans w) w
  have loop := loop_bound ctx _ _ _ heightCap inputCap (degreeCap+1).size degreeCap widthCap h i indices n w
  have admin := admin_mono _ _ (degreeCap+1).size degreeCap indices n
  unfold SEAElkiesKernelPointWork.budget kernelPrice
  omega

omit [Fact (Nat.Prime p)] in
theorem negative_bound (ctx : Context p height width) (bits count counter heightCap widthCap bitsCap countCap counterCap : Nat)
    (h : height ≤ heightCap) (w : width ≤ widthCap) (b : bits ≤ bitsCap) (n : count ≤ countCap) (c : counter ≤ counterCap) :
    SEAElkiesSignedNegativeWork.budget ctx bits count counter ≤ negativePrice heightCap widthCap bitsCap countCap counterCap := by
  have opposite := CurvePointInputPrices.neg_bound height width heightCap widthCap h w
  have same := CurvePointInputPrices.equality_bound ctx heightCap widthCap h w
  have appended := append_mono bits count counter bitsCap countCap counterCap b n c
  have comparison : (2*bits+1)^2 ≤ (2*bitsCap+1)^2 := by gcongr
  unfold SEAElkiesSignedNegativeWork.budget SEAElkiesSignedNegativeWork.compareBudget SEAElkiesSignedOppositeWork.budget negativePrice
  omega

omit [Fact (Nat.Prime p)] in
theorem comparisons_bound (ctx : Context p height width) (bits count counter heightCap widthCap bitsCap countCap counterCap : Nat)
    (h : height ≤ heightCap) (w : width ≤ widthCap) (b : bits ≤ bitsCap) (n : count ≤ countCap) (c : counter ≤ counterCap) :
    SEAElkiesSignedComparisonsWork.budget ctx bits count counter ≤ comparisonsPrice heightCap widthCap bitsCap countCap counterCap := by
  have same := CurvePointInputPrices.equality_bound ctx heightCap widthCap h w
  have appended := append_mono bits count counter bitsCap countCap counterCap b n c
  have negative := negative_bound ctx bits (count+1) counter heightCap widthCap bitsCap (countCap+1) counterCap h w b (by omega) c
  unfold SEAElkiesSignedComparisonsWork.budget comparisonsPrice
  omega

omit [Fact (Nat.Prime p)] in
theorem signed_row_bound (ctx : Context p height width) (low : List Int) (leading : Int)
    (bits count counter heightCap inputCap degreeCap widthCap bitsCap countCap counterCap : Nat)
    (h : height ≤ heightCap) (i : SEAElkiesKernelPointWork.inputBits low leading ≤ inputCap) (d : low.length ≤ degreeCap)
    (w : width ≤ widthCap) (b : bits ≤ bitsCap) (n : count ≤ countCap) (c : counter ≤ counterCap) :
    SEAElkiesSignedRowWork.genericBudget ctx low leading bits count counter ≤
      signedRowPrice heightCap inputCap degreeCap widthCap bitsCap countCap counterCap := by
  have kernel := kernel_bound ctx low leading heightCap inputCap degreeCap widthCap h i d w
  have equal := CurveQuotientQueryInputPrices.equality_mono height width heightCap widthCap h w
  have compared := comparisons_bound ctx bits count counter heightCap widthCap bitsCap countCap counterCap h w b n c
  unfold SEAElkiesSignedRowWork.genericBudget SEAElkiesSignedRowWork.continuedBudget signedRowPrice
  omega

omit [Fact (Nat.Prime p)] in
theorem uniform_bound (ctx : Context p height width) (low : List Int) (leading : Int)
    (bits count counter rows heightCap inputCap degreeCap widthCap bitsCap countCap counterCap rowCap : Nat)
    (h : height ≤ heightCap) (i : SEAElkiesKernelPointWork.inputBits low leading ≤ inputCap) (d : low.length ≤ degreeCap)
    (w : width ≤ widthCap) (b : bits ≤ bitsCap) (n : count ≤ countCap) (c : counter ≤ counterCap) (r : rows ≤ rowCap) :
    SEAElkiesScanBudget.uniformBudget ctx low leading bits counter count rows ≤
      uniformPrice heightCap inputCap degreeCap widthCap bitsCap countCap counterCap rowCap := by
  have row := signed_row_bound ctx low leading bits count counter heightCap inputCap degreeCap widthCap bitsCap countCap counterCap h i d w b n c
  have added := CurvePointInputPrices.host_add_bound ctx heightCap widthCap h w
  have controlled := control_mono bits bitsCap b
  unfold SEAElkiesScanBudget.uniformBudget uniformPrice
  gcongr

omit [Fact (Nat.Prime p)] in
theorem complete_bound (ctx : Context p height width) (low : List Int) (leading : Int)
    (ell heightCap inputCap degreeCap widthCap level : Nat)
    (h : height ≤ heightCap) (i : SEAElkiesKernelPointWork.inputBits low leading ≤ inputCap) (d : low.length ≤ degreeCap)
    (w : width ≤ widthCap) (e : ell ≤ level) :
    SEAElkiesScanSelection.budget ctx ell low leading ≤ completePrice heightCap inputCap degreeCap widthCap level := by
  have indices := Nat.size_le_size e
  have scan := uniform_bound ctx low leading ell.size ell ell.size ((ell-1)/2) heightCap inputCap degreeCap widthCap
    level.size level level.size ((level-1)/2) h i d w indices e indices (by omega)
  have selection : SEAElkiesScanSelection.selectionBudget ell ≤ SEAElkiesScanSelection.selectionBudget level := by
    unfold SEAElkiesScanSelection.selectionBudget
    gcongr
  unfold SEAElkiesScanSelection.budget SEAElkiesScanBudget.completeBudget completePrice
  omega

omit [Fact (Nat.Prime p)] in
theorem retained_bound (ctx : Context p height width) (input : SEAElkiesRetainedRetryStep.Inputs ctx)
    (heightCap inputCap degreeCap widthCap level : Nat)
    (h : height ≤ heightCap) (i : SEAElkiesKernelPointWork.inputBits input.kernelLow input.kernelLead ≤ inputCap)
    (d : input.kernelLow.length ≤ degreeCap) (w : width ≤ widthCap) (e : input.ell ≤ level) :
    SEAElkiesRetainedScanWork.budget ctx input ≤ retainedPrice heightCap inputCap degreeCap widthCap level := by
  have image := CurveFrobeniusInputPrices.retained_image_bound ctx heightCap widthCap h w
  have scan := complete_bound ctx input.kernelLow input.kernelLead input.ell heightCap inputCap degreeCap widthCap level h i d w e
  unfold SEAElkiesRetainedScanWork.budget retainedPrice
  omega

omit [Fact (Nat.Prime p)] in
theorem queries_bound (ctx : Context p height width) (input : SEAElkiesRetainedRetryStep.Inputs ctx) (level : Nat) (within : input.ell ≤ level) :
    SEAElkiesRetainedScanWork.queries ctx input ≤ queryCap level := by
  unfold SEAElkiesRetainedScanWork.queries SEAElkiesScanControl.queries queryCap
  omega

end Cryptopals.CurveElkiesScanInputPrices
