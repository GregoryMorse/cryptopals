import SchoofQueryProgram

/-! Exact reached-query structure of both hosts' projective trace attempt.
The final candidate comparison deliberately skips the unused last add,
matching the actual exception/short-circuit program. -/
namespace Cryptopals.SchoofTraceQueries

open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofIntegerExceptions
open Cryptopals.SchoofQueryProgram

variable {R : Type*}

def doubleProgram (ops : Arithmetic R) (a : R) (point : SchoofProjective.Point R) :
    Program R (SchoofProjective.Point R) :=
  (ask point.z).bind fun zZero =>
    if zZero then .done (infinity ops)
    else (ask point.y).bind fun yZero =>
      .done (if yZero then infinity ops else doubleFormula ops a point)

def addProgram (ops : Arithmetic R) (a : R) (left right : SchoofProjective.Point R) :
    Program R (SchoofProjective.Point R) :=
  (ask left.z).bind fun leftZero =>
    if leftZero then .done right
    else (ask right.z).bind fun rightZero =>
      if rightZero then .done left
      else (ask (crossX ops left right)).bind fun hZero =>
        if hZero then (ask (crossY ops left right)).bind fun rZero =>
          if rZero then doubleProgram ops a left else .done (infinity ops)
        else .done (addDistinctFormula ops left right)

theorem eval_doubleProgram (ops : Arithmetic R) (a : R) (point : SchoofProjective.Point R) :
    eval ops (doubleProgram ops a point) = SchoofIntegerExceptions.doubleHost ops a point := by
  simp only [doubleProgram, eval_bind, eval_ask, SchoofIntegerExceptions.doubleHost]
  congr 1
  funext zZero
  cases zZero <;> simp only [Bool.false_eq_true, ↓reduceIte, eval_done, eval_bind, eval_ask]

theorem eval_addProgram (ops : Arithmetic R) (a : R) (left right : SchoofProjective.Point R) :
    eval ops (addProgram ops a left right) = SchoofIntegerExceptions.addHost ops a left right := by
  simp only [addProgram, eval_bind, eval_ask, SchoofIntegerExceptions.addHost]
  congr 1
  funext leftZero
  cases leftZero <;> simp only [Bool.false_eq_true, ↓reduceIte, eval_done, eval_bind, eval_ask]
  congr 1
  funext rightZero
  cases rightZero <;> simp only [Bool.false_eq_true, ↓reduceIte, eval_done, eval_bind, eval_ask]
  congr 1
  funext hZero
  cases hZero <;> simp only [Bool.false_eq_true, ↓reduceIte, eval_done, eval_bind, eval_ask]
  congr 1
  funext rZero
  cases rZero <;> simp only [Bool.false_eq_true, ↓reduceIte, eval_done, eval_doubleProgram]

def scaleLoopProgram (ops : Arithmetic R) (a : R) (scalar : Nat)
    (acc base : SchoofProjective.Point R) : Program R (SchoofProjective.Point R) :=
  if scalar = 0 then .done acc
  else
    (if scalar % 2 = 1 then addProgram ops a acc base else .done acc).bind fun nextAcc =>
      (doubleProgram ops a base).bind fun nextBase =>
        scaleLoopProgram ops a (scalar / 2) nextAcc nextBase
termination_by scalar
decreasing_by omega

def scalePointProgram (ops : Arithmetic R) (a : R) (scalar : Nat)
    (base : SchoofProjective.Point R) : Program R (SchoofProjective.Point R) :=
  scaleLoopProgram ops a scalar (infinity ops) base

theorem eval_scaleLoopProgram (ops : Arithmetic R) (a : R) (scalar : Nat)
    (acc base : SchoofProjective.Point R) :
    eval ops (scaleLoopProgram ops a scalar acc base) =
      SchoofIntegerExceptions.scaleLoop ops a scalar acc base := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
    by_cases zero : scalar = 0
    · simp only [scaleLoopProgram, SchoofIntegerExceptions.scaleLoop, zero, ↓reduceIte, eval_done]
    · rw [scaleLoopProgram, SchoofIntegerExceptions.scaleLoop, ite_eq_right zero, ite_eq_right zero, eval_bind]
      have first : eval ops (if scalar % 2 = 1 then addProgram ops a acc base else .done acc) =
          (if scalar % 2 = 1 then SchoofIntegerExceptions.addHost ops a acc base else .returned acc) := by
        split <;> simp only [eval_addProgram, eval_done]
      rw [first]
      congr 1
      funext nextAcc
      rw [eval_bind, eval_doubleProgram]
      congr 1
      funext nextBase
      exact ih (scalar / 2) (by omega) nextAcc nextBase

theorem eval_scalePointProgram (ops : Arithmetic R) (a : R) (scalar : Nat)
    (base : SchoofProjective.Point R) :
    eval ops (scalePointProgram ops a scalar base) = SchoofIntegerExceptions.scalePoint ops a scalar base :=
  eval_scaleLoopProgram ops a scalar (infinity ops) base

def sameProgram (ops : Arithmetic R) (left right : SchoofProjective.Point R) : Program R Bool :=
  (ask left.z).bind fun leftZero =>
    (ask right.z).bind fun rightZero =>
      if leftZero then .done rightZero
      else if rightZero then .done false
      else (ask (crossX ops right left)).bind fun xEqual =>
        if xEqual then ask (crossY ops right left) else .done false

theorem eval_sameProgram (ops : Arithmetic R) (left right : SchoofProjective.Point R) :
    eval ops (sameProgram ops left right) = SchoofIntegerExceptions.samePoint ops left right := by
  simp only [sameProgram, SchoofIntegerExceptions.samePoint, eval_bind, eval_ask]
  congr 1
  funext leftZero
  congr 1
  funext rightZero
  cases leftZero <;> cases rightZero <;>
    simp only [Bool.false_eq_true, ↓reduceIte, eval_done, eval_bind, eval_ask]
  congr 1
  funext xEqual
  cases xEqual <;> simp only [Bool.false_eq_true, ↓reduceIte, eval_ask, eval_done]

def matchesProgram (ops : Arithmetic R) (a : R) (target image : SchoofProjective.Point R) :
    Nat → Nat → SchoofProjective.Point R → Program R (List Nat)
  | 0, _, _ => .done []
  | remaining + 1, index, candidate =>
    (sameProgram ops target candidate).bind fun isMatch =>
      let head := if isMatch then [index] else []
      if remaining = 0 then .done head
      else (addProgram ops a candidate image).bind fun next =>
        (matchesProgram ops a target image remaining (index + 1) next).bind
          (fun tail => .done (head ++ tail))

theorem eval_matchesProgram (ops : Arithmetic R) (a : R) (target image : SchoofProjective.Point R)
    (remaining index : Nat) (candidate : SchoofProjective.Point R) :
    eval ops (matchesProgram ops a target image remaining index candidate) =
      SchoofIntegerExceptions.matchesFrom ops a target image remaining index candidate := by
  induction remaining generalizing index candidate with
  | zero => rfl
  | succ remaining ih =>
    simp only [matchesProgram, SchoofIntegerExceptions.matchesFrom, eval_bind, eval_sameProgram]
    congr 1
    funext isMatch
    by_cases last : remaining = 0
    · simp only [ite_eq_left last, eval_done]
    · simp only [ite_eq_right last, eval_bind, eval_addProgram]
      congr 1
      funext next
      rw [ih]
      rfl

def traceProgram (ops : Arithmetic R) (a : R) (characteristic ell : Nat)
    (point image second : SchoofProjective.Point R) : Program R (List Nat) :=
  (scalePointProgram ops a (characteristic % ell) point).bind fun scaled =>
    (addProgram ops a second scaled).bind fun target =>
      matchesProgram ops a target image ell 0 (infinity ops)

theorem eval_traceProgram (ops : Arithmetic R) (a : R) (characteristic ell : Nat)
    (point image second : SchoofProjective.Point R) :
    eval ops (traceProgram ops a characteristic ell point image second) =
      SchoofIntegerExceptions.traceScan ops a characteristic ell point image second := by
  simp only [traceProgram, SchoofIntegerExceptions.traceScan, eval_bind, eval_scalePointProgram]
  congr 1
  funext scaled
  rw [eval_addProgram]
  congr 1
  funext target
  exact eval_matchesProgram ops a target image ell 0 (infinity ops)

end Cryptopals.SchoofTraceQueries
