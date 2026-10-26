import SchoofIntegerExceptions

set_option autoImplicit false

/-! Preserve exception values when connecting reached-work reports to the
established projective value programs. Every error carries the exact
coordinate whose zero query failed; erasing its proof loses no runtime data. -/
namespace Cryptopals.SchoofPointExceptionValues

open SchoofIntegerProjective SchoofIntegerExceptions

def toExcept {R A : Type} {ops : Arithmetic R} : Outcome ops A → Except R A
  | .returned value => .ok value
  | .split value _ => .error value

def checkValue {R : Type} (ops : Arithmetic R) (value : R) : Except R Bool :=
  match ops.isZero value with
  | none => .error value
  | some result => .ok result

theorem returned {R A : Type} (ops : Arithmetic R) (value : A) :
    toExcept (Outcome.returned (ops := ops) value)=.ok value := rfl

theorem split {R A : Type} (ops : Arithmetic R) (value : R) (failed : ops.isZero value=none) :
    toExcept (Outcome.split (A := A) value failed)=.error value := rfl

theorem bind_result {R A B : Type} (ops : Arithmetic R) (first : Outcome ops A) (next : A → Outcome ops B) :
    toExcept (first.bind next)=(toExcept first).bind (fun value => toExcept (next value)) := by
  cases first <;> rfl

theorem check_result {R : Type} (ops : Arithmetic R) (value : R) :
    toExcept (check ops value)=checkValue ops value := by
  unfold check checkValue
  split <;> simp_all only [toExcept]

theorem erase_result {R A : Type} (ops : Arithmetic R) (outcome : Outcome ops A) :
    (toExcept outcome).toOption=outcome.erase := by
  cases outcome <;> rfl

theorem failed_query {R A : Type} (ops : Arithmetic R) (outcome : Outcome ops A) (value : R)
    (failed : toExcept outcome=.error value) : ops.isZero value=none := by
  cases outcome with
  | returned answer => cases failed
  | split coordinate proof =>
      have same := Except.error.inj failed
      subst value
      exact proof

theorem double_result {R : Type} (ops : Arithmetic R) (a : R) (point : SchoofProjective.Point R) :
    toExcept (SchoofIntegerExceptions.doubleHost ops a point)=
      (checkValue ops point.z).bind (fun zZero =>
        if zZero then .ok (infinity ops)
        else (checkValue ops point.y).bind (fun yZero =>
          .ok (if yZero then infinity ops else doubleFormula ops a point))) := by
  simp only [SchoofIntegerExceptions.doubleHost,bind_result,check_result,apply_ite,returned]

theorem add_result {R : Type} (ops : Arithmetic R) (a : R) (left right : SchoofProjective.Point R) :
    toExcept (SchoofIntegerExceptions.addHost ops a left right)=
      (checkValue ops left.z).bind (fun leftZero =>
        if leftZero then .ok right else
          (checkValue ops right.z).bind (fun rightZero =>
            if rightZero then .ok left else
              (checkValue ops (crossX ops left right)).bind (fun hZero =>
                if hZero then (checkValue ops (crossY ops left right)).bind (fun rZero =>
                  if rZero then toExcept (SchoofIntegerExceptions.doubleHost ops a left)
                  else .ok (infinity ops))
                else .ok (addDistinctFormula ops left right)))) := by
  simp only [SchoofIntegerExceptions.addHost,bind_result,check_result,apply_ite,returned]

theorem same_result {R : Type} (ops : Arithmetic R) (left right : SchoofProjective.Point R) :
    toExcept (SchoofIntegerExceptions.samePoint ops left right)=
      (checkValue ops left.z).bind (fun leftZero =>
        (checkValue ops right.z).bind (fun rightZero =>
          if leftZero then .ok rightZero else if rightZero then .ok false else
            (checkValue ops (crossX ops right left)).bind (fun xEqual =>
              if xEqual then checkValue ops (crossY ops right left) else .ok false))) := by
  rw [SchoofIntegerExceptions.samePoint,bind_result,check_result]
  congr 1
  funext leftZero
  rw [bind_result,check_result]
  congr 1
  funext rightZero
  cases leftZero <;> cases rightZero <;>
    simp only [Bool.false_eq_true,↓reduceIte,returned,bind_result,check_result]
  congr 1
  funext xEqual
  cases xEqual <;> simp only [Bool.false_eq_true,↓reduceIte,check_result,returned]

end Cryptopals.SchoofPointExceptionValues
