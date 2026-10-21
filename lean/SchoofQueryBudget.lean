import SchoofTraceQueries
import Mathlib.Data.Nat.Size

/-! Finite reached-zero-test bounds for the literal projective attempt.
These count queries, including the first failed test. They are neither a
bound on coefficient bit operations nor a wall-clock estimate. The bound
holds for every cache policy, including policies that stop with a split. -/
namespace Cryptopals.SchoofQueryBudget

open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofQueryProgram
open Cryptopals.SchoofTraceQueries

variable {R A B S : Type*}

def depth : Program R A → Nat
  | .done _ => 0
  | .query _ next => 1 + max (depth (next false)) (depth (next true))

theorem depth_done (value : A) : depth (.done (R := R) value) = 0 := rfl

theorem depth_ask (value : R) : depth (ask value) = 1 := rfl

theorem depth_bind_le (first : Program R A) (next : A → Program R B) (limit : Nat)
    (bounded : ∀ value, depth (next value) ≤ limit) :
    depth (first.bind next) ≤ depth first + limit := by
  induction first with
  | done value => simpa only [Program.bind, depth, Nat.zero_add] using bounded value
  | query value branch ih =>
    simp only [Program.bind, depth]
    have left := ih false
    have right := ih true
    omega

theorem depth_bind_bounded (first : Program R A) (next : A → Program R B)
    (firstLimit nextLimit : Nat) (firstBound : depth first ≤ firstLimit)
    (nextBound : ∀ value, depth (next value) ≤ nextLimit) :
    depth (first.bind next) ≤ firstLimit + nextLimit := by
  exact (depth_bind_le first next nextLimit nextBound).trans (Nat.add_le_add_right firstBound _)

theorem depth_ask_bind_bounded (value : R) (next : Bool → Program R A) (limit : Nat)
    (bounded : ∀ flag, depth (next flag) ≤ limit) :
    depth ((ask value).bind next) ≤ 1 + limit :=
  depth_bind_bounded (ask value) next 1 limit (by rfl) bounded

/-- The exact number of reached tests for an arbitrary stateful policy.
`none` consumes its test and stops; no later branch is charged. -/
def visits (query : S → R → Option Bool × S) : Program R A → S → Nat
  | .done _, _ => 0
  | .query value next, state =>
    let observed := query state value
    match observed.1 with
    | none => 1
    | some flag => 1 + visits query (next flag) observed.2

theorem visits_le_depth (query : S → R → Option Bool × S)
    (program : Program R A) (state : S) : visits query program state ≤ depth program := by
  induction program generalizing state with
  | done value => rfl
  | query value next ih =>
    simp only [visits, depth]
    split
    · omega
    · rename_i flag observed
      have bound := ih flag (query state value).2
      cases flag <;> omega

theorem double_depth (ops : Arithmetic R) (a : R) (point : SchoofProjective.Point R) :
    depth (doubleProgram ops a point) ≤ 2 := by
  apply depth_ask_bind_bounded _ _ 1
  intro flag
  cases flag <;> simp [depth, ask, Program.bind]

theorem add_depth (ops : Arithmetic R) (a : R) (left right : SchoofProjective.Point R) :
    depth (addProgram ops a left right) ≤ 6 := by
  apply depth_ask_bind_bounded _ _ 5
  intro leftZero
  cases leftZero
  · apply depth_ask_bind_bounded _ _ 4
    intro rightZero
    cases rightZero
    · apply depth_ask_bind_bounded _ _ 3
      intro hZero
      cases hZero
      · simp [depth]
      · apply depth_ask_bind_bounded _ _ 2
        intro rZero
        cases rZero
        · simp [depth]
        · exact double_depth ops a left
    · simp [depth]
  · simp [depth]

private theorem half_size (scalar : Nat) (nonzero : scalar ≠ 0) :
    Nat.size (scalar / 2) + 1 = Nat.size scalar := by
  have bitNonzero : Nat.bit (Nat.bodd scalar) (Nat.div2 scalar) ≠ 0 := by
    simpa only [Nat.bit_bodd_div2] using nonzero
  have size := Nat.size_bit bitNonzero
  rw [Nat.bit_bodd_div2] at size
  simpa only [Nat.div2_val, Nat.succ_eq_add_one] using size.symm

theorem scaleLoop_depth (ops : Arithmetic R) (a : R) (scalar : Nat)
    (acc base : SchoofProjective.Point R) :
    depth (scaleLoopProgram ops a scalar acc base) ≤ 8 * Nat.size scalar := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
    by_cases zero : scalar = 0
    · simp [scaleLoopProgram, zero, depth]
    · rw [scaleLoopProgram, ite_eq_right zero]
      have first : depth (if scalar % 2 = 1 then addProgram ops a acc base else .done acc) ≤ 6 := by
        split
        · exact add_depth ops a acc base
        · simp [depth]
      have rest (nextAcc : SchoofProjective.Point R) :
          depth ((doubleProgram ops a base).bind fun nextBase =>
            scaleLoopProgram ops a (scalar / 2) nextAcc nextBase) ≤
              2 + 8 * Nat.size (scalar / 2) := by
        apply depth_bind_bounded _ _ 2 _ (double_depth ops a base)
        intro nextBase
        exact ih (scalar / 2) (by omega) nextAcc nextBase
      have bound := depth_bind_bounded _ _ 6 (2 + 8 * Nat.size (scalar / 2)) first rest
      have size := half_size scalar zero
      omega

theorem scalePoint_depth (ops : Arithmetic R) (a : R) (scalar : Nat)
    (base : SchoofProjective.Point R) :
    depth (scalePointProgram ops a scalar base) ≤ 8 * Nat.size scalar :=
  scaleLoop_depth ops a scalar (infinity ops) base

theorem same_depth (ops : Arithmetic R) (left right : SchoofProjective.Point R) :
    depth (sameProgram ops left right) ≤ 4 := by
  apply depth_ask_bind_bounded _ _ 3
  intro leftZero
  apply depth_ask_bind_bounded _ _ 2
  intro rightZero
  cases leftZero <;> cases rightZero <;> simp [depth, ask, Program.bind]

theorem matches_depth (ops : Arithmetic R) (a : R) (target image : SchoofProjective.Point R)
    (remaining index : Nat) (candidate : SchoofProjective.Point R) :
    depth (matchesProgram ops a target image remaining index candidate) ≤ 10 * remaining - 6 := by
  induction remaining generalizing index candidate with
  | zero => simp [matchesProgram, depth]
  | succ remaining ih =>
    rw [matchesProgram]
    by_cases last : remaining = 0
    · subst remaining
      simpa only [↓reduceIte] using
        (depth_bind_bounded (sameProgram ops target candidate) _ 4 0
          (same_depth ops target candidate) (by intro flag; simp [depth]))
    · have after (isMatch : Bool) :
          depth (if remaining = 0 then .done (if isMatch then [index] else [])
            else (addProgram ops a candidate image).bind fun next =>
              (matchesProgram ops a target image remaining (index + 1) next).bind
                (fun tail => .done ((if isMatch then [index] else []) ++ tail))) ≤
                  6 + (10 * remaining - 6) := by
        rw [ite_eq_right last]
        apply depth_bind_bounded _ _ 6 _ (add_depth ops a candidate image)
        intro next
        simpa only [Nat.add_zero] using
          (depth_bind_bounded _ _ (10 * remaining - 6) 0 (ih (index + 1) next)
            (by intro tail; simp [depth]))
      have bound := depth_bind_bounded _ _ 4 (6 + (10 * remaining - 6))
        (same_depth ops target candidate) after
      exact bound.trans (by omega)

theorem trace_depth (ops : Arithmetic R) (a : R) (characteristic ell : Nat)
    (point image second : SchoofProjective.Point R) (positive : 0 < ell) :
    depth (traceProgram ops a characteristic ell point image second) ≤
      8 * Nat.size (characteristic % ell) + 10 * ell := by
  unfold traceProgram
  have after (scaled : SchoofProjective.Point R) :
      depth ((addProgram ops a second scaled).bind fun target =>
        matchesProgram ops a target image ell 0 (infinity ops)) ≤ 10 * ell := by
    have bound := depth_bind_bounded _ _ 6 (10 * ell - 6) (add_depth ops a second scaled)
      (fun target => matches_depth ops a target image ell 0 (infinity ops))
    omega
  exact depth_bind_bounded _ _ _ _ (scalePoint_depth ops a (characteristic % ell) point) after

theorem trace_visits (query : S → R → Option Bool × S) (ops : Arithmetic R)
    (a : R) (characteristic ell : Nat) (point image second : SchoofProjective.Point R)
    (positive : 0 < ell) (state : S) :
    visits query (traceProgram ops a characteristic ell point image second) state ≤
      8 * Nat.size (characteristic % ell) + 10 * ell :=
  (visits_le_depth query _ state).trans (trace_depth ops a characteristic ell point image second positive)

end Cryptopals.SchoofQueryBudget
