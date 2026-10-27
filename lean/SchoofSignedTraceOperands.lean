import SchoofVerifiedInitialAttemptWork

set_option autoImplicit false

/-! Signed components project their starting point and both Frobenius
images to pairs with no y coefficient. This stronger invariant propagates
through the complete trace, including its actual exceptional coordinate. -/
namespace Cryptopals.SchoofSignedTraceOperands

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofFixedCanonicalArrays
open SchoofPointRuntime SchoofPointSchedules SchoofPointExceptionValues
open SchoofPreparedStartContracts SchoofSignedProductWork

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

def Constant (value : Value) : Prop := value.2=[]

def ConstantPoint (point : Point) : Prop := Constant point.x ∧ Constant point.y ∧ Constant point.z

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem reduction_nil (ctx : Context p height width) : SchoofCubicCacheWork.manual p ctx.initial []=[] := by
  have meaning := SchoofReductionDispatchWork.schoolbook_correct true p ctx.initial [] ctx.initialValid
  have zero : denote p (SchoofCubicCacheWork.manual p ctx.initial [])=0 := by
    change denote p (SchoofReductionWrapperWork.result p true ctx.initial [])=0
    simpa only [show denote p ([] : List Int)=0 from rfl,zero_modByMonic] using meaning
  have empty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p _).mpr zero
  rwa [(SchoofReducedTraceOperands.reduction_reduced ctx.initial []).1] at empty

theorem product_nil_left (ctx : Context p height width) (value : List Int) :
    SchoofModularProductWork.manual p ctx.initial [] value=[] := by
  change SchoofCubicCacheWork.manual p ctx.initial (multiplyIntegerLoops p [] value)=[]
  exact reduction_nil ctx

theorem product_nil_right (ctx : Context p height width) (value : List Int) :
    SchoofModularProductWork.manual p ctx.initial value []=[] := by
  have nilProduct : multiplyIntegerLoops p value []=[] := by cases value <;> rfl
  change SchoofCubicCacheWork.manual p ctx.initial (multiplyIntegerLoops p value [])=[]
  rw [nilProduct,reduction_nil]

theorem sum_nil (ctx : Context p height width) : SchoofModularSumWork.manual p ctx.initial [] []=[] :=
  reduction_nil ctx

theorem product_constant (ctx : Context p height width) (left right : Value)
    (hl : Constant left) (hr : Constant right) :
    Constant (SchoofPairProductWork.manual p ctx.initial ctx.cubic left right) := by
  change SchoofModularSumWork.manual p ctx.initial
    (SchoofModularProductWork.manual p ctx.initial left.1 right.2)
    (SchoofModularProductWork.manual p ctx.initial left.2 right.1)=[]
  rw [show right.2=[] from hr,show left.2=[] from hl,product_nil_right,product_nil_left,sum_nil]

theorem manual_closed (ctx : Context p height width) : SchoofIntegerValidity.Closed (manualArithmetic ctx) Constant := by
  constructor
  · rfl
  · rfl
  · intro left right hl hr
    change SchoofModularSumWork.manual p ctx.initial left.2 right.2=[]
    rw [show left.2=[] from hl,show right.2=[] from hr,sum_nil]
  · intro value valid
    change sourceIntegerNeg p value.2=[]
    rw [show value.2=[] from valid]
    rfl
  · exact fun left right hl hr => product_constant ctx left right hl hr
  · intro value scalar valid
    exact product_constant ctx value (SchoofPairScaleWork.constant p (scalar:Int)) valid rfl

omit [Fact (Nat.Prime p)] in
theorem coefficient_constant (ctx : Context p height width) (input : List Int) :
    Constant (SchoofPointDoubleWork.coefficient ctx input) := rfl

omit [Fact (Nat.Prime p)] in
theorem point_reference_constant (ctx : Context p height width) (raw : List Int) :
    ConstantPoint (SchoofPreparedPointReads.pointReference ctx (some raw)) := ⟨rfl,rfl,rfl⟩

omit [Fact (Nat.Prime p)] in
theorem projection_constant (ctx : Context p height width) (raw : List Int) (value : Value) :
    Constant (SchoofProjectionWork.manual p ctx.initial (some raw) value) := rfl

omit [Fact (Nat.Prime p)] in
theorem images_constant (ctx : Context p height width) (field : Nat) (raw : List Int) :
    let images := SchoofFrobeniusWorkMeaning.manual p field ctx.initial ctx.cubic (some raw)
    ConstantPoint images.1 ∧ ConstantPoint images.2 :=
  ⟨⟨rfl,projection_constant ctx raw _,rfl⟩,⟨rfl,projection_constant ctx raw _,rfl⟩⟩

theorem trace_failed_constant (ctx : Context p height width) (input : List Int)
    (field ell : Nat) (point image second : Point) (pointConstant : ConstantPoint point)
    (imageConstant : ConstantPoint image) (secondConstant : ConstantPoint second) (value : Value)
    (failed : SchoofPointTraceWork.traceReference ctx input field ell point image second=.error value) : Constant value := by
  have safe := SchoofIntegerValidity.traceScan_safe (manualArithmetic ctx) Constant (manual_closed ctx)
    (SchoofPointDoubleWork.coefficient ctx input) (coefficient_constant ctx input) field ell point image second
    ⟨pointConstant.1,pointConstant.2.1,pointConstant.2.2⟩
    ⟨imageConstant.1,imageConstant.2.1,imageConstant.2.2⟩
    ⟨secondConstant.1,secondConstant.2.1,secondConstant.2.2⟩
  cases outcome : SchoofIntegerExceptions.traceScan (manualArithmetic ctx) (SchoofPointDoubleWork.coefficient ctx input)
      field ell point image second with
  | returned answer => simp only [SchoofPointTraceWork.traceReference,outcome,toExcept] at failed; cases failed
  | split coordinate proof =>
      have same : coordinate=value := Except.error.inj (by simpa only [SchoofPointTraceWork.traceReference,outcome,toExcept] using failed)
      subst value
      rw [outcome] at safe
      exact safe

theorem after_failed_constant (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : SchoofPreparedInitializationWork.Prepared) (raw : List Int) (signed : prepared.root=some raw)
    (point : Point) (pointConstant : ConstantPoint point) (value : Value)
    (failed : SchoofPreparedAttemptWork.afterReference ctx field ell a prepared point=.error value) : Constant value := by
  cases observedImages : SchoofPreparedFrobeniusFrame.signedReference ctx field prepared.root with
  | none => simp only [SchoofPreparedAttemptWork.afterReference,observedImages] at failed; cases failed
  | some images =>
      have imageEq : images=SchoofFrobeniusWorkMeaning.manual p field.toNat ctx.initial ctx.cubic prepared.root := by
        unfold SchoofPreparedFrobeniusFrame.signedReference at observedImages
        split at observedImages
        · exact (Option.some.inj observedImages).symm
        · cases observedImages
      have imageConstant : ConstantPoint images.1 ∧ ConstantPoint images.2 := by
        rw [imageEq,signed]
        exact images_constant ctx field.toNat raw
      cases trace : SchoofPointTraceWork.traceReference ctx [a] field.toNat ell point images.1 images.2 with
      | error coordinate =>
          have same : coordinate=value := by
            have errorSame : (Except.error coordinate : Except Value SchoofPreparedAttemptWork.Result)=.error value := by
              simpa only [SchoofPreparedAttemptWork.afterReference,observedImages,SchoofPointTraceWork.selectionReference,trace,Except.bind] using failed
            exact Except.error.inj errorSame
          subst value
          exact trace_failed_constant ctx [a] field.toNat ell point images.1 images.2 pointConstant imageConstant.1 imageConstant.2 coordinate trace
      | ok values =>
          simp only [SchoofPreparedAttemptWork.afterReference,observedImages,SchoofPointTraceWork.selectionReference,trace,Except.bind] at failed
          cases failed

omit [Fact (Nat.Prime p)] in
theorem stored_root_some (ctx : Context p height width) (a : Int) (raw : List Int) :
    ∃ stored, (initializeValues ctx a (some raw)).root=some stored := by
  unfold initializeValues SchoofPreparedInitializationWork.execute
  split <;> exact ⟨_,rfl⟩

theorem execute_failed_constant (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell : Nat)
    (a : Int) (aBound : a.natAbs.size≤height) (raw : List Int) (rootBound : Bounded height width raw) (value : Value)
    (failed : (SchoofPreparedAttemptWork.execute ctx field ell a (some raw)).result=.error value) : Constant value := by
  have bound : ∀ stored, (some raw : Option (List Int))=some stored → Bounded height width stored := by
    intro stored same; cases same; exact rootBound
  have erased := (SchoofPreparedAttemptWork.execute_closed ctx wide field ell field.natAbs.size ell.size le_rfl le_rfl a aBound (some raw) bound).1.symm.trans failed
  let prepared := initializeValues ctx a (some raw)
  change (if prepared.accepted then SchoofPreparedAttemptWork.afterReference ctx field ell a prepared (SchoofPreparedPointReads.pointReference ctx prepared.root)
    else .ok .initializationRejected)=.error value at erased
  split at erased
  · obtain ⟨stored,signed⟩ := stored_root_some ctx a raw
    apply after_failed_constant ctx field ell a prepared stored signed _ _ value erased
    rw [signed]
    exact point_reference_constant ctx stored
  · cases erased

theorem verified_after_failed_constant (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : SchoofPreparedInitializationWork.Prepared) (raw : List Int) (signed : prepared.root=some raw)
    (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : SchoofVerifiedInitialAttemptWork.afterReference ctx field ell a prepared state valid=.error value) : Constant value := by
  obtain ⟨status,checked⟩ := SchoofVerifiedInitialAttemptWork.checks_result_exists ctx state valid
  rw [SchoofVerifiedInitialAttemptWork.afterReference,checked] at failed
  cases status with
  | squarefreeRejected => cases failed
  | cubicRejected => cases failed
  | accepted =>
      change (SchoofPreparedAttemptWork.afterReference ctx field ell a prepared
        (SchoofPreparedPointReads.pointReference ctx prepared.root)).bind
          (fun answer => .ok (SchoofVerifiedInitialAttemptWork.Result.attempt answer))=.error value at failed
      cases observed : SchoofPreparedAttemptWork.afterReference ctx field ell a prepared
          (SchoofPreparedPointReads.pointReference ctx prepared.root) with
      | ok answer => rw [observed] at failed; cases failed
      | error coordinate =>
          have same : coordinate=value := Except.error.inj (by simpa only [observed,Except.bind] using failed)
          subst value
          apply after_failed_constant ctx field ell a prepared raw signed _ _ coordinate observed
          rw [signed]
          exact point_reference_constant ctx raw

theorem read_failed_constant (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell fieldBits indexBits : Nat)
    (fieldBound : field.natAbs.size≤fieldBits) (indexBound : ell.size≤ indexBits)
    (a : Int) (aBound : Bounded height width [a]) (prepared : SchoofPreparedInitializationWork.Prepared)
    (generated : Generated ctx prepared) (raw : List Int) (signed : prepared.root=some raw)
    (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (SchoofPreparedAttemptWork.afterRead ctx field ell a prepared state).result=.error value) : Constant value := by
  have erased := (SchoofPreparedAttemptWork.after_read_checked ctx wide field ell fieldBits indexBits fieldBound indexBound
    a aBound prepared generated state valid).1.symm.trans failed
  apply after_failed_constant ctx field ell a prepared raw signed _ _ value erased
  rw [signed]
  exact point_reference_constant ctx raw

theorem verified_execute_failed_constant (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell : Nat)
    (a : Int) (aBound : a.natAbs.size≤height) (raw : List Int)
    (bound : ∀ stored, (some raw : Option (List Int))=some stored → Bounded height width stored) (value : Value)
    (failed : (SchoofVerifiedInitialAttemptWork.execute ctx wide field ell a aBound (some raw) bound).result=.error value) : Constant value := by
  have erased := (SchoofVerifiedInitialAttemptWork.execute_closed ctx wide field ell field.natAbs.size ell.size le_rfl le_rfl a aBound
    (some raw) bound).1.symm.trans failed
  let prepared := initializeValues ctx a (some raw)
  let generated := initialization_contracts ctx wide a aBound (some raw) bound
  change (if prepared.accepted then SchoofVerifiedInitialAttemptWork.afterReference ctx field ell a prepared ⟨prepared.state,[]⟩ generated.valid
    else .ok .initializationRejected)=.error value at erased
  split at erased
  · obtain ⟨stored,signed⟩ := stored_root_some ctx a raw
    exact verified_after_failed_constant ctx field ell a prepared stored signed ⟨prepared.state,[]⟩ generated.valid value erased
  · cases erased

end Cryptopals.SchoofSignedTraceOperands
