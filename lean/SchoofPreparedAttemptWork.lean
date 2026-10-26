import SchoofPreparedStartContracts
import SchoofPreparedTraceBody

set_option autoImplicit false

/-! One complete freshly initialized component attempt. Initialization
and field rejection are distinct from the exact coordinate-valued split.
All starting invariants are derived from initialization, and every reached
prefix (including discarded work) contributes to the complete envelope. -/
namespace Cryptopals.SchoofPreparedAttemptWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPreparationPrimitivesWork
open SchoofPointRuntime SchoofPointSchedules SchoofPointScheduleBounds
open SchoofUnitCacheLookupWork SchoofPointBranchRules SchoofReachedWork
open SchoofPreparedStartContracts SchoofCandidateListWork

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value
abbrev Prepared := SchoofPreparedInitializationWork.Prepared

inductive Result where
  | initializationRejected
  | fieldRejected
  | selected (answer : Selection)
  deriving DecidableEq

def ResultGood (ell : Nat) : Result → Prop
  | .selected answer => SchoofPointTraceWork.SelectionGood ell answer
  | _ => True

variable {p height width : Nat} [Fact (Nat.Prime p)]

def readRun (ctx : Context p height width) (prepared : Prepared) : Run Runtime Value Point := fun state =>
  let actual := SchoofPreparedPointReads.readPoint ctx prepared.x prepared.root state.arithmetic
  ⟨.ok actual.value,⟨actual.state,state.units⟩,actual.cost⟩

theorem read_checked (ctx : Context p height width) (wide : 2≤width) (prepared : Prepared)
    (generated : Generated ctx prepared) :
    Checked ctx 0 (SchoofPreparedPointReads.budget ctx) (readRun ctx prepared)
      (.ok (SchoofPreparedPointReads.pointReference ctx prepared.root)) (GoodPoint p height width) := by
  intro state valid
  have frame := SchoofPreparedPointReads.read_point_closed ctx wide prepared.x generated.xBound generated.xReady
    prepared.root generated.rootBound (fun raw stored host => (generated.rootReady raw stored host).1)
    state.arithmetic valid.1 valid.2.1
  have erased := SchoofPreparedPointReads.read_point_reference ctx prepared.x generated.xCorrect prepared.root
    generated.rootReady state.arithmetic valid.2.1
  have potentialEq := SchoofPreparedPointReads.read_point_potential ctx prepared.x prepared.root state.arithmetic
  refine ⟨congrArg Except.ok erased,⟨frame.2.1,frame.2.2.1,valid.2.2⟩,by simp [readRun,entries],?_,?_⟩
  · intro point returned
    cases returned
    exact frame.1
  · change (SchoofPreparedPointReads.readPoint ctx prepared.x prepared.root state.arithmetic).cost+
        potential height ctx.initial.length width (SchoofPreparedPointReads.readPoint ctx prepared.x prepared.root state.arithmetic).state≤_
    rw [potentialEq]
    simpa only [statePotential,Nat.zero_mul,Nat.add_zero] using Nat.add_le_add_right frame.2.2.2 (statePotential ctx state)

omit [Fact (Nat.Prime p)] in
theorem reference_some (ctx : Context p height width) (field : Int) (root : Option (List Int))
    (images : SchoofFrobeniusWork.Images)
    (found : SchoofPreparedFrobeniusFrame.signedReference ctx field root=some images) :
    0≤field ∧ field%2=1 := by
  by_contra rejected
  simp only [SchoofPreparedFrobeniusFrame.signedReference,ite_eq_right rejected] at found
  cases found

noncomputable def afterPoint (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : Prepared) (point : Point) : Run Runtime Value Result :=
  bind (SchoofPreparedFrobeniusFrame.run ctx field prepared.x prepared.root) (fun images =>
    match images with
    | none => returnRun .fieldRejected 8
    | some images => bind (SchoofPreparedTraceBody.run ctx [a] field.toNat ell point images.1 images.2)
        (fun answer => returnRun (.selected answer) 8))

noncomputable def afterReference (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : Prepared) (point : Point) : Except Value Result :=
  match SchoofPreparedFrobeniusFrame.signedReference ctx field prepared.root with
  | none => .ok .fieldRejected
  | some images =>
      (SchoofPointTraceWork.selectionReference (SchoofPointTraceWork.traceReference ctx [a] field.toNat ell point images.1 images.2)).bind
        (fun answer => .ok (.selected answer))

def afterBudget (ctx : Context p height width) (field : Int) (ell fieldBits indexBits : Nat) : Nat :=
  SchoofSignedFrobeniusEntryWork.budget height ctx.initial.length width fieldBits+
    (SchoofPreparedTraceBody.budget ctx field.toNat ell fieldBits indexBits+9)+1

theorem after_checked (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell fieldBits indexBits : Nat)
    (fieldBound : field.natAbs.size≤fieldBits) (indexBound : ell.size≤ indexBits)
    (a : Int) (inputBound : Bounded height width [a]) (prepared : Prepared) (generated : Generated ctx prepared)
    (point : Point) (pointGood : GoodPoint p height width point) :
    Checked ctx (SchoofPointTraceWork.traceQueries field.toNat ell) (afterBudget ctx field ell fieldBits indexBits)
      (afterPoint ctx field ell a prepared point) (afterReference ctx field ell a prepared point) (ResultGood ell) := by
  have frame := SchoofPreparedFrobeniusFrame.run_checked ctx wide field fieldBits fieldBound prepared.x generated.xBound
    generated.xCorrect prepared.root generated.rootBound generated.rootReady
  have tail : ∀ optionImages, SchoofPreparedFrobeniusFrame.OptionGood p height width optionImages →
      (.ok (SchoofPreparedFrobeniusFrame.signedReference ctx field prepared.root) : Except Value (Option SchoofFrobeniusWork.Images))=.ok optionImages →
      Checked ctx (SchoofPointTraceWork.traceQueries field.toNat ell)
        (SchoofPreparedTraceBody.budget ctx field.toNat ell fieldBits indexBits+9)
        (match optionImages with
        | none => returnRun .fieldRejected 8
        | some images => bind (SchoofPreparedTraceBody.run ctx [a] field.toNat ell point images.1 images.2)
            (fun answer => returnRun (.selected answer) 8))
        (match optionImages with
        | none => .ok .fieldRejected
        | some images => (SchoofPointTraceWork.selectionReference (SchoofPointTraceWork.traceReference ctx [a] field.toNat ell point images.1 images.2)).bind
            (fun answer => .ok (.selected answer))) (ResultGood ell) := by
    intro optionImages good selected
    cases optionImages with
    | none =>
        exact checked_weaken ctx 0 8 (SchoofPointTraceWork.traceQueries field.toNat ell)
          (SchoofPreparedTraceBody.budget ctx field.toNat ell fieldBits indexBits+9)
          (returnRun Result.fieldRejected 8) (.ok Result.fieldRejected) (ResultGood ell)
          (return_checked ctx Result.fieldRejected 8 (ResultGood ell) trivial) (by omega) (by omega)
    | some images =>
        have accepted := reference_some ctx field prepared.root images (Except.ok.inj selected)
        have bits := SchoofSignedFrobeniusEntryWork.natural_bits field fieldBits accepted.1 fieldBound
        have inputs := good images rfl
        have body := SchoofPreparedTraceBody.body_checked ctx [a] inputBound field.toNat ell fieldBits indexBits
          bits indexBound point images.1 images.2 pointGood inputs.1 inputs.2
        have joined := checked_bind ctx (SchoofPointTraceWork.traceQueries field.toNat ell)
          (SchoofPreparedTraceBody.budget ctx field.toNat ell fieldBits indexBits) 0 8
          (SchoofPreparedTraceBody.run ctx [a] field.toNat ell point images.1 images.2)
          (fun answer => returnRun (.selected answer) 8)
          (SchoofPointTraceWork.selectionReference (SchoofPointTraceWork.traceReference ctx [a] field.toNat ell point images.1 images.2))
          (fun answer => .ok (.selected answer)) (SchoofPointTraceWork.SelectionGood ell) (ResultGood ell) body
          (fun answer bounded => return_checked ctx (Result.selected answer) 8 (ResultGood ell) bounded)
        simpa only [Nat.add_zero,Nat.add_assoc] using joined
  have joined := checked_bind_refined ctx 0 (SchoofSignedFrobeniusEntryWork.budget height ctx.initial.length width fieldBits)
    (SchoofPointTraceWork.traceQueries field.toNat ell) (SchoofPreparedTraceBody.budget ctx field.toNat ell fieldBits indexBits+9)
    (SchoofPreparedFrobeniusFrame.run ctx field prepared.x prepared.root) _ _ _
    (SchoofPreparedFrobeniusFrame.OptionGood p height width) (ResultGood ell) frame tail
  simpa only [afterPoint,afterReference,afterBudget,Nat.zero_add,Except.bind] using joined

noncomputable def afterRead (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (prepared : Prepared) : Run Runtime Value Result :=
  bind (readRun ctx prepared) (afterPoint ctx field ell a prepared)

def readBudget (ctx : Context p height width) (field : Int) (ell fieldBits indexBits : Nat) : Nat :=
  SchoofPreparedPointReads.budget ctx+afterBudget ctx field ell fieldBits indexBits+1

theorem after_read_checked (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell fieldBits indexBits : Nat)
    (fieldBound : field.natAbs.size≤fieldBits) (indexBound : ell.size≤ indexBits)
    (a : Int) (inputBound : Bounded height width [a]) (prepared : Prepared) (generated : Generated ctx prepared) :
    Checked ctx (SchoofPointTraceWork.traceQueries field.toNat ell) (readBudget ctx field ell fieldBits indexBits)
      (afterRead ctx field ell a prepared)
      (afterReference ctx field ell a prepared (SchoofPreparedPointReads.pointReference ctx prepared.root)) (ResultGood ell) := by
  have joined := checked_bind_known ctx 0 (SchoofPreparedPointReads.budget ctx)
    (SchoofPointTraceWork.traceQueries field.toNat ell) (afterBudget ctx field ell fieldBits indexBits)
    (readRun ctx prepared) (afterPoint ctx field ell a prepared)
    (SchoofPreparedPointReads.pointReference ctx prepared.root)
    (afterReference ctx field ell a prepared (SchoofPreparedPointReads.pointReference ctx prepared.root))
    (GoodPoint p height width) (ResultGood ell) (read_checked ctx wide prepared generated)
    (fun pointGood => after_checked ctx wide field ell fieldBits indexBits fieldBound indexBound a inputBound prepared generated
      (SchoofPreparedPointReads.pointReference ctx prepared.root) pointGood)
  simpa only [afterRead,readBudget,Nat.zero_add] using joined

noncomputable def execute (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (root : Option (List Int)) : Report Runtime Value Result :=
  let prepared := initializeValues ctx a root
  if prepared.accepted then
    let actual := afterRead ctx field ell a prepared ⟨prepared.state,[]⟩
    ⟨actual.result,actual.state,prepared.cost+actual.cost+4⟩
  else ⟨.ok .initializationRejected,⟨prepared.state,[]⟩,prepared.cost+4⟩

noncomputable def reference (ctx : Context p height width) (field : Int) (ell : Nat) (a : Int)
    (root : Option (List Int)) : Except Value Result :=
  let prepared := initializeValues ctx a root
  if prepared.accepted then afterReference ctx field ell a prepared (SchoofPreparedPointReads.pointReference ctx prepared.root)
  else .ok .initializationRejected

def budget (ctx : Context p height width) (field : Int) (ell fieldBits indexBits : Nat) : Nat :=
  initialBudget ctx+readBudget ctx field ell fieldBits indexBits+4

theorem execute_closed (ctx : Context p height width) (wide : 2≤width) (field : Int) (ell fieldBits indexBits : Nat)
    (fieldBound : field.natAbs.size≤fieldBits) (indexBound : ell.size≤ indexBits)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) :
    let actual := execute ctx field ell a root
    let q := SchoofPointTraceWork.traceQueries field.toNat ell
    actual.result=reference ctx field ell a root ∧ Valid ctx actual.state ∧ entries actual.state≤q ∧
      (∀ result, actual.result=.ok result → ResultGood ell result) ∧
      actual.cost+statePotential ctx actual.state≤budget ctx field ell fieldBits indexBits+q*queryBudget ctx q := by
  let prepared := initializeValues ctx a root
  have generated := initialization_contracts ctx wide a aBound root rootBound
  have initialization := initialization_work ctx wide a aBound root rootBound
  have aInput := (SchoofPreparedInitializationWork.literal_bounds p height width (Fact.out : Nat.Prime p).one_lt ctx.within wide a aBound).2
  have body := after_read_checked ctx wide field ell fieldBits indexBits fieldBound indexBound a aInput prepared generated
    ⟨prepared.state,[]⟩ generated.valid
  obtain ⟨erased,valid,growth,returned,work⟩ := body
  change entries _≤0+SchoofPointTraceWork.traceQueries field.toNat ell at growth
  simp only [Nat.zero_add] at growth
  change _≤readBudget ctx field ell fieldBits indexBits+
    SchoofPointTraceWork.traceQueries field.toNat ell*queryBudget ctx (0+SchoofPointTraceWork.traceQueries field.toNat ell)+
      potential height ctx.initial.length width prepared.state at work
  simp only [Nat.zero_add] at work
  change prepared.cost+potential height ctx.initial.length width prepared.state≤ initialBudget ctx at initialization
  by_cases accepted : prepared.accepted=true
  · simp only [execute,reference,show initializeValues ctx a root=prepared from rfl,ite_eq_left accepted]
    refine ⟨erased,valid,growth,returned,?_⟩
    unfold budget
    omega
  · simp only [execute,reference,show initializeValues ctx a root=prepared from rfl,ite_eq_right accepted]
    refine ⟨trivial,generated.valid,by simp [entries],?_,?_⟩
    · intro result selected
      cases selected
      trivial
    · change prepared.cost+4+potential height ctx.initial.length width prepared.state≤_
      unfold budget
      omega

end Cryptopals.SchoofPreparedAttemptWork
