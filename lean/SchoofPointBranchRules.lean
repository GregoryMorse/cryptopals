import SchoofPointFieldLaws
import SchoofPointScheduleBounds
import SchoofPointExceptionValues

set_option autoImplicit false

/-! Branch composition refines the returned value with its actual reference
reply. Literal guards use the exact selected branch, and returned values
carry explicit control charges. All rules retain complete failed work. -/
namespace Cryptopals.SchoofPointBranchRules

open SchoofSignedProductWork SchoofUnitCacheLookupWork
open SchoofPointRuntime SchoofReachedWork SchoofPointRegisters SchoofPointSchedules
open SchoofPointScheduleBounds

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem manual_check (ctx : Context p height width) (value : Value) :
    SchoofPointExceptionValues.checkValue (manualArithmetic ctx) value=
      optionResult value (uncached ctx value) := by
  unfold SchoofPointExceptionValues.checkValue
  change (match uncached ctx value with
    | none => Except.error value
    | some result => Except.ok result)=optionResult value (uncached ctx value)
  cases uncached ctx value <;> rfl

theorem checked_refined {A : Type} (ctx : Context p height width) (q c : Nat)
    (run : Run Runtime Value A) (reference : Except Value A) (post : A → Prop)
    (spec : Checked ctx q c run reference post) :
    Checked ctx q c run reference (fun value => post value ∧ reference=.ok value) := by
  intro state valid
  obtain ⟨erased,frame,growth,returned,work⟩ := spec state valid
  exact ⟨erased,frame,growth,
    fun value found => ⟨returned value found,erased.symm.trans found⟩,work⟩

theorem checked_bind_refined {A B : Type} (ctx : Context p height width)
    (q c r d : Nat) (first : Run Runtime Value A) (next : A → Run Runtime Value B)
    (reference : Except Value A) (laterReference : A → Except Value B)
    (middle : A → Prop) (post : B → Prop)
    (head : Checked ctx q c first reference middle)
    (tail : ∀ value, middle value → reference=.ok value →
      Checked ctx r d (next value) (laterReference value) post) :
    Checked ctx (q+r) (c+d+1) (bind first next) (reference.bind laterReference) post :=
  checked_bind ctx q c r d first next reference laterReference
    (fun value => middle value ∧ reference=.ok value) post
    (checked_refined ctx q c first reference middle head)
    (fun value good => tail value good.1 good.2)

theorem checked_bind_known {A B : Type} (ctx : Context p height width)
    (q c r d : Nat) (first : Run Runtime Value A) (next : A → Run Runtime Value B)
    (known : A) (reference : Except Value B) (middle : A → Prop) (post : B → Prop)
    (head : Checked ctx q c first (.ok known) middle)
    (tail : middle known → Checked ctx r d (next known) reference post) :
    Checked ctx (q+r) (c+d+1) (bind first next) reference post := by
  have result := checked_bind_refined ctx q c r d first next (.ok known) (fun _ => reference) middle post head
    (fun value good selected => by
      have same := Except.ok.inj selected
      subst value
      exact tail good)
  exact result

theorem option_result_ok_iff {A : Type} (value : Value) (answer : Option A) (result : A) :
    optionResult value answer=.ok result ↔ answer=some result := by
  cases answer <;> simp only [optionResult,reduceCtorEq,Except.ok.injEq,Option.some.injEq]

theorem query_then_checked {A : Type} (ctx : Context p height width)
    (value : Value) (good : GoodValue p height width value) (q c : Nat)
    (next : Bool → Run Runtime Value A) (reference : Bool → Except Value A) (post : A → Prop)
    (tail : ∀ flag, uncached ctx value=some flag → Checked ctx q c (next flag) (reference flag) post) :
    Checked ctx (1+q) (0+c+1) (bind (query ctx value) next)
      ((optionResult value (uncached ctx value)).bind reference) post :=
  checked_bind_refined ctx 1 0 q c (query ctx value) next (optionResult value (uncached ctx value))
    reference (fun _ => True) post (query_checked ctx value good)
    (fun flag _ found => tail flag ((option_result_ok_iff value (uncached ctx value) flag).mp found))

def returnRun {A : Type} (value : A) (fee : Nat) : Run Runtime Value A :=
  fun state => ⟨.ok value,state,fee⟩

theorem return_checked {A : Type} (ctx : Context p height width) (value : A)
    (fee : Nat) (post : A → Prop) (good : post value) :
    Checked ctx 0 fee (returnRun value fee) (.ok value) post := by
  intro state valid
  refine ⟨rfl,valid,by simp [returnRun,entries],?_,by simp [returnRun]⟩
  intro other selected
  cases selected
  exact good

def literalGuard {A : Type} (value : Value) (yes no : Run Runtime Value A) : Run Runtime Value A :=
  bind (SchoofPointArithmetic.literalZero value) (fun flag => if flag then yes else no)

theorem literal_guard_false_checked {A : Type} (ctx : Context p height width)
    (value : Value) (good : GoodValue p height width value) (nonzero : value≠([],[]))
    (q c : Nat) (yes no : Run Runtime Value A) (reference : Except Value A) (post : A → Prop)
    (selected : Checked ctx q c no reference post) :
    Checked ctx q ((equalityBudget height width+2)+c+1)
      (literalGuard value yes no) reference post := by
  have head : Checked ctx 0 (equalityBudget height width+2)
      (SchoofPointArithmetic.literalZero value) (.ok false) (fun _ => True) := by
    simpa only [nonzero,decide_false] using SchoofPointArithmetic.literal_zero_checked ctx value good
  have result := checked_bind_known ctx 0 (equalityBudget height width+2) q c
    (SchoofPointArithmetic.literalZero value) (fun flag => if flag then yes else no)
    false reference (fun _ => True) post head (fun _ => selected)
  simpa only [literalGuard,Nat.zero_add] using result

theorem literal_guard_true_checked {A : Type} (ctx : Context p height width)
    (value : Value) (good : GoodValue p height width value) (zero : value=([],[]))
    (q c : Nat) (yes no : Run Runtime Value A) (reference : Except Value A) (post : A → Prop)
    (selected : Checked ctx q c yes reference post) :
    Checked ctx q ((equalityBudget height width+2)+c+1)
      (literalGuard value yes no) reference post := by
  have head : Checked ctx 0 (equalityBudget height width+2)
      (SchoofPointArithmetic.literalZero value) (.ok true) (fun _ => True) := by
    simpa only [zero,decide_true] using SchoofPointArithmetic.literal_zero_checked ctx value good
  have result := checked_bind_known ctx 0 (equalityBudget height width+2) q c
    (SchoofPointArithmetic.literalZero value) (fun flag => if flag then yes else no)
    true reference (fun _ => True) post head (fun _ => selected)
  simpa only [literalGuard,Nat.zero_add] using result

theorem one_good (ctx : Context p height width) : GoodValue p height width ([1],[]) := by
  have zero := zero_good p height width
  exact ⟨⟨SchoofCachedPowerWork.one_normalized p,zero.1.1⟩,
    SchoofPairPowerWork.one_bounded p height width (Fact.out : Nat.Prime p).one_lt ctx.within
      (by have := ctx.positive; have := ctx.degreeBound; omega)⟩

theorem infinity_good (ctx : Context p height width) :
    GoodPoint p height width (SchoofIntegerProjective.infinity (manualArithmetic ctx)) :=
  ⟨zero_good p height width,one_good ctx,zero_good p height width⟩

def seed (left right : Point) : Registers
  | 0 => left.x
  | 1 => left.y
  | 2 => left.z
  | 3 => right.x
  | 4 => right.y
  | 5 => right.z
  | _ => ([],[])

omit [Fact (Nat.Prime p)] in
theorem seed_good (left right : Point) (hl : GoodPoint p height width left) (hr : GoodPoint p height width right) :
    GoodRegisters p height width (seed left right) := by
  intro index
  match index with
  | 0 => exact hl.1
  | 1 => exact hl.2.1
  | 2 => exact hl.2.2
  | 3 => exact hr.1
  | 4 => exact hr.2.1
  | 5 => exact hr.2.2
  | n+6 => exact zero_good p height width

theorem seed_left (left right : Point) : pointAt (seed left right) 0 1 2=left := by
  cases left
  rfl

theorem seed_right (left right : Point) : pointAt (seed left right) 3 4 5=right := by
  cases right
  rfl

end Cryptopals.SchoofPointBranchRules
