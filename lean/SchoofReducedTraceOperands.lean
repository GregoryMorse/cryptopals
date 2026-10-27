import SchoofPreparedAttemptMeaning
import SchoofIntegerValidity

set_option autoImplicit false

/-! Degree and coefficient bounds for every reached trace coordinate,
including the exact coordinate carried by an unsuccessful zero query.
The reduction invariant is stronger than a global width bound and is
derived from the manual arithmetic, not assumed for an error payload. -/
namespace Cryptopals.SchoofReducedTraceOperands

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofPointRuntime SchoofPointSchedules SchoofPointScheduleBounds
open SchoofUnitCacheLookupWork SchoofPreparedStartContracts
open SchoofPreparedAttemptWork SchoofPointExceptionValues

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

def ReducedArray (p degree : Nat) (values : List Int) : Prop :=
  normalizeFieldArray p values=values ∧ values.length≤degree

def ReducedValue (p degree : Nat) (value : Value) : Prop :=
  ReducedArray p degree value.1 ∧ ReducedArray p degree value.2

def ReducedPoint (p degree : Nat) (point : Point) : Prop :=
  ReducedValue p degree point.x ∧ ReducedValue p degree point.y ∧ ReducedValue p degree point.z

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem reduction_reduced (initial input : List Int) :
    ReducedArray p initial.length (SchoofCubicCacheWork.manual p initial input) := by
  refine ⟨SchoofReductionWrapperWork.result_canonical p (Fact.out : Nat.Prime p).pos true initial input,?_⟩
  exact (normalizeFieldArray_length_le p _).trans (SchoofReductionWrapperWork.raw_result_length p true initial input)

theorem sum_reduced (initial left right : List Int) :
    ReducedArray p initial.length (SchoofModularSumWork.manual p initial left right) :=
  reduction_reduced initial _

theorem product_reduced (initial left right : List Int) :
    ReducedArray p initial.length (SchoofModularProductWork.manual p initial left right) :=
  reduction_reduced initial _

omit [Fact (Nat.Prime p)] in
theorem negative_reduced (degree : Nat) (values : List Int) (valid : ReducedArray p degree values) :
    ReducedArray p degree (sourceIntegerNeg p values) := by
  refine ⟨SchoofPolynomialArrayBounds.source_neg_canonical p values,?_⟩
  exact (trimIntegerHighZeros_length_le _).trans (by
    simpa only [reduceIntegerCoefficients,List.length_map] using valid.2)

omit [Fact (Nat.Prime p)] in
theorem zero_reduced (degree : Nat) : ReducedValue p degree ([],[]) := by
  simp [ReducedValue,ReducedArray,normalizeFieldArray,reduceIntegerCoefficients,trimIntegerHighZeros]

theorem one_reduced (degree : Nat) (positive : 0<degree) : ReducedValue p degree ([1],[]) := by
  have zero := zero_reduced (p := p) degree
  exact ⟨⟨SchoofCachedPowerWork.one_normalized p,by simp only [List.length_singleton]; omega⟩,zero.2⟩

theorem manual_closed (ctx : Context p height width) :
    SchoofIntegerValidity.Closed (manualArithmetic ctx) (ReducedValue p ctx.initial.length) := by
  constructor
  · exact zero_reduced _
  · exact one_reduced _ ctx.positive
  · intro left right _ _
    exact ⟨sum_reduced ctx.initial _ _,sum_reduced ctx.initial _ _⟩
  · intro value valid
    exact ⟨negative_reduced _ value.1 valid.1,negative_reduced _ value.2 valid.2⟩
  · intro left right _ _
    exact ⟨sum_reduced ctx.initial _ _,sum_reduced ctx.initial _ _⟩
  · intro value scalar _
    exact ⟨sum_reduced ctx.initial _ _,sum_reduced ctx.initial _ _⟩

theorem reduced_good (ctx : Context p height width) (value : Value)
    (reduced : ReducedValue p ctx.initial.length value) : GoodValue p height width value := by
  exact ⟨⟨reduced.1.1,reduced.2.1⟩,
    canonical_bounded p height width ctx.within value.1
      (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ reduced.1.1)
      (reduced.1.2.trans ctx.degreeBound),
    canonical_bounded p height width ctx.within value.2
      (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ reduced.2.1)
      (reduced.2.2.trans ctx.degreeBound)⟩

omit [Fact (Nat.Prime p)] in
theorem point_valid (degree : Nat) (point : Point) (valid : ReducedPoint p degree point) :
    SchoofIntegerValidity.PointValid (ReducedValue p degree) point := ⟨valid.1,valid.2.1,valid.2.2⟩

theorem coefficient_reduced (ctx : Context p height width) (input : List Int) :
    ReducedValue p ctx.initial.length (SchoofPointDoubleWork.coefficient ctx input) :=
  ⟨reduction_reduced ctx.initial input,(zero_reduced _).2⟩

theorem point_reference_reduced (ctx : Context p height width) (root : Option (List Int)) :
    ReducedPoint p ctx.initial.length (SchoofPreparedPointReads.pointReference ctx root) := by
  have zero := zero_reduced (p := p) ctx.initial.length
  have one := one_reduced (p := p) ctx.initial.length ctx.positive
  cases root with
  | none => exact ⟨⟨reduction_reduced ctx.initial [0,1],zero.2⟩,⟨zero.1,one.1⟩,one⟩
  | some raw => exact ⟨⟨reduction_reduced ctx.initial [0,1],zero.2⟩,⟨reduction_reduced ctx.initial raw,zero.2⟩,one⟩

theorem power_reduced (ctx : Context p height width) (input : List Int) (exponent : Nat) :
    ReducedArray p ctx.initial.length (SchoofPreparationPrimitivesWork.manualPower p ctx.initial input exponent) := by
  let state := (initializeValues ctx 0 none).state
  have correct := SchoofPreparedInitializationWork.execute_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid 0 none
  have erased := SchoofPreparationPrimitivesWork.power_manual ctx.csharp p ctx.initial ctx.cubic input
    ctx.initialValid exponent state correct
  rw [← erased]
  exact ⟨SchoofPreparationPrimitivesWork.power_canonical ctx.csharp p ctx.initial input exponent state,
    SchoofPreparationPrimitivesWork.power_length ctx.csharp p ctx.initial input exponent ctx.positive state⟩

theorem projection_reduced (ctx : Context p height width) (root : Option (List Int)) (value : Value) :
    ReducedValue p ctx.initial.length (SchoofProjectionWork.manual p ctx.initial root value) := by
  cases root with
  | none => exact ⟨reduction_reduced ctx.initial _,reduction_reduced ctx.initial _⟩
  | some raw => exact ⟨sum_reduced ctx.initial _ _,(zero_reduced _).2⟩

theorem images_reduced (ctx : Context p height width) (field : Nat) (root : Option (List Int)) :
    let images := SchoofFrobeniusWorkMeaning.manual p field ctx.initial ctx.cubic root
    ReducedPoint p ctx.initial.length images.1 ∧ ReducedPoint p ctx.initial.length images.2 := by
  have zero := zero_reduced (p := p) ctx.initial.length
  have one := one_reduced (p := p) ctx.initial.length ctx.positive
  exact ⟨⟨⟨power_reduced ctx _ _,zero.2⟩,projection_reduced ctx root _,one⟩,
    ⟨⟨power_reduced ctx _ _,zero.2⟩,projection_reduced ctx root _,one⟩⟩

theorem trace_failed_reduced (ctx : Context p height width) (input : List Int)
    (field ell : Nat) (point image second : Point)
    (pointValid : ReducedPoint p ctx.initial.length point)
    (imageValid : ReducedPoint p ctx.initial.length image)
    (secondValid : ReducedPoint p ctx.initial.length second) (value : Value)
    (failed : SchoofPointTraceWork.traceReference ctx input field ell point image second=.error value) :
    ReducedValue p ctx.initial.length value := by
  have safe := SchoofIntegerValidity.traceScan_safe (manualArithmetic ctx) (ReducedValue p ctx.initial.length)
    (manual_closed ctx) (SchoofPointDoubleWork.coefficient ctx input) (coefficient_reduced ctx input)
    field ell point image second (point_valid _ _ pointValid) (point_valid _ _ imageValid) (point_valid _ _ secondValid)
  cases outcome : SchoofIntegerExceptions.traceScan (manualArithmetic ctx) (SchoofPointDoubleWork.coefficient ctx input)
      field ell point image second with
  | returned answer => simp only [SchoofPointTraceWork.traceReference,outcome,toExcept] at failed; cases failed
  | split coordinate proof =>
      have same : coordinate=value := Except.error.inj (by simpa only [SchoofPointTraceWork.traceReference,outcome,toExcept] using failed)
      subst value
      rw [outcome] at safe
      exact safe

theorem after_failed_reduced (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : SchoofPreparedInitializationWork.Prepared) (point : Point)
    (pointValid : ReducedPoint p ctx.initial.length point) (value : Value)
    (failed : afterReference ctx field ell a prepared point=.error value) :
    ReducedValue p ctx.initial.length value := by
  cases observedImages : SchoofPreparedFrobeniusFrame.signedReference ctx field prepared.root with
  | none => simp only [afterReference,observedImages] at failed; cases failed
  | some images =>
      have imageEq : images=SchoofFrobeniusWorkMeaning.manual p field.toNat ctx.initial ctx.cubic prepared.root := by
        unfold SchoofPreparedFrobeniusFrame.signedReference at observedImages
        split at observedImages
        · exact (Option.some.inj observedImages).symm
        · cases observedImages
      have imageValid := images_reduced ctx field.toNat prepared.root
      rw [← imageEq] at imageValid
      cases trace : SchoofPointTraceWork.traceReference ctx [a] field.toNat ell point images.1 images.2 with
      | error coordinate =>
          have same : coordinate=value := by
            have errorSame : (Except.error coordinate : Except Value Result)=.error value := by
              simpa only [afterReference,observedImages,SchoofPointTraceWork.selectionReference,trace,Except.bind] using failed
            exact Except.error.inj errorSame
          subst value
          exact trace_failed_reduced ctx [a] field.toNat ell point images.1 images.2 pointValid imageValid.1 imageValid.2 coordinate trace
      | ok values =>
          simp only [afterReference,observedImages,SchoofPointTraceWork.selectionReference,trace,Except.bind] at failed
          cases failed

theorem execute_failed_reduced (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell : Nat)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) (value : Value)
    (failed : (SchoofPreparedAttemptWork.execute ctx field ell a root).result=.error value) :
    ReducedValue p ctx.initial.length value := by
  have erased := (execute_closed ctx wide field ell field.natAbs.size ell.size le_rfl le_rfl a aBound root rootBound).1.symm.trans failed
  let prepared := initializeValues ctx a root
  change (if prepared.accepted then afterReference ctx field ell a prepared (SchoofPreparedPointReads.pointReference ctx prepared.root)
    else .ok .initializationRejected)=.error value at erased
  split at erased
  · exact after_failed_reduced ctx field ell a prepared _ (point_reference_reduced ctx prepared.root) value erased
  · cases erased

theorem execute_failed_good (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell : Nat)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) (value : Value)
    (failed : (SchoofPreparedAttemptWork.execute ctx field ell a root).result=.error value) :
    GoodValue p height width value :=
  reduced_good ctx value (execute_failed_reduced ctx wide field ell a aBound root rootBound value failed)

theorem execute_failed_nonunit (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell : Nat)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) (value : Value)
    (failed : (SchoofPreparedAttemptWork.execute ctx field ell a root).result=.error value) :
    value≠([],[]) ∧ sourceMonicGcd p (SchoofPairNormWork.manual p ctx.initial ctx.cubic value) (ctx.initial++[1])≠[1] := by
  have query := SchoofPreparedAttemptMeaning.execute_failed_query ctx wide field ell field.natAbs.size ell.size le_rfl le_rfl a aBound root rootBound value failed
  constructor
  · intro zero
    simp only [uncached,zero,↓reduceIte] at query
    cases query
  · intro unit
    unfold uncached at query
    rw [unit] at query
    split at query <;> simp_all only [↓reduceIte,reduceCtorEq]

end Cryptopals.SchoofReducedTraceOperands
