import SEAControllerMatchScan

set_option autoImplicit false

/-! A source-shaped fuel counter for the SEA two-list scan.  Exhaustion
returns `none`; a successful return contains every candidate of the
corresponding unbounded scan. -/
namespace Cryptopals.SEAControllerBudgetedScan

def scanBucket {L V : Type*} (budget work : Nat) (emit : L → Option V) :
    List L → Option (Nat × List V)
  | [] => some (work, [])
  | left :: rest =>
      if work = budget then none
      else do
        let (nextWork, tail) ← scanBucket budget (work + 1) emit rest
        some (nextWork, (emit left).toList ++ tail)

theorem scanBucket_complete {L V : Type*}
    (budget work : Nat) (emit : L → Option V) (lefts : List L)
    (nextWork : Nat) (results : List V)
    (returned : scanBucket budget work emit lefts =
      some (nextWork, results)) :
    results = lefts.filterMap emit := by
  induction lefts generalizing work nextWork results with
  | nil => simpa [scanBucket] using congrArg Prod.snd (Option.some.inj returned).symm
  | cons left rest ih =>
      simp only [scanBucket] at returned
      split at returned
      · simp at returned
      · cases step : scanBucket budget (work + 1) emit rest with
        | none => simp [step] at returned
        | some pair =>
            rcases pair with ⟨after, tail⟩
            simp [step] at returned
            rcases returned with ⟨_, resultEq⟩
            subst results
            cases h : emit left with
            | none => simpa [List.filterMap_cons, h] using ih _ _ _ step
            | some value =>
                simpa [List.filterMap_cons, h] using
                  congrArg (List.cons value) (ih _ _ _ step)

def scanRights {R L V : Type*} (budget work : Nat)
    (bucket : R → List L) (emit : R → L → Option V) :
    List R → Option (Nat × List V)
  | [] => some (work, [])
  | right :: rest =>
      if work = budget then none
      else do
        let (afterBucket, head) ← scanBucket budget (work + 1)
          (emit right) (bucket right)
        let (afterRest, tail) ← scanRights budget afterBucket bucket emit rest
        some (afterRest, head ++ tail)

theorem scanRights_complete {R L V : Type*}
    (budget work : Nat) (bucket : R → List L)
    (emit : R → L → Option V) (rights : List R)
    (nextWork : Nat) (results : List V)
    (returned : scanRights budget work bucket emit rights =
      some (nextWork, results)) :
    results = rights.flatMap (fun right => (bucket right).filterMap (emit right)) := by
  induction rights generalizing work nextWork results with
  | nil => simpa [scanRights] using congrArg Prod.snd (Option.some.inj returned).symm
  | cons right rest ih =>
      simp only [scanRights] at returned
      split at returned
      · simp at returned
      · cases headStep : scanBucket budget (work + 1)
            (emit right) (bucket right) with
        | none => simp [headStep] at returned
        | some pair =>
            rcases pair with ⟨afterBucket, head⟩
            cases tailStep : scanRights budget afterBucket bucket emit rest with
            | none => simp [headStep, tailStep] at returned
            | some pair =>
                rcases pair with ⟨afterRest, tail⟩
                simp [headStep, tailStep] at returned
                rcases returned with ⟨_, resultEq⟩
                subst results
                have headCorrect := scanBucket_complete budget (work + 1)
                  (emit right) (bucket right) afterBucket head headStep
                have tailCorrect := ih _ _ _ tailStep
                simp [headCorrect, tailCorrect]

def boundedScan {R L V : Type*} (budget initialWork : Nat)
    (bucket : R → List L) (emit : R → L → Option V)
    (rights : List R) : Option (List V) :=
  (scanRights budget initialWork bucket emit rights).map Prod.snd

theorem boundedScan_some_is_complete {R L V : Type*}
    (budget initialWork : Nat) (bucket : R → List L)
    (emit : R → L → Option V) (rights : List R)
    (results : List V)
    (returned : boundedScan budget initialWork bucket emit rights =
      some results) :
    results = rights.flatMap
      (fun right => (bucket right).filterMap (emit right)) := by
  unfold boundedScan at returned
  cases step : scanRights budget initialWork bucket emit rights with
  | none => simp [step] at returned
  | some pair =>
      rcases pair with ⟨work, output⟩
      simp [step] at returned
      subst results
      exact scanRights_complete budget initialWork bucket emit rights
        work output step

open SEAControllerMatchScan

def collisionBucket {G : Type*} [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (lefts : List Int) (right : Int) : List Int :=
  lefts.filter fun left => decide (q - left • g1 = right • g2)

def boundedEmit (trace modulus leftMod rightMod bound : Int) (right left : Int) :
    Option Int :=
  let candidate := trace + modulus * (rightMod * left + leftMod * right)
  if -bound ≤ candidate ∧ candidate ≤ bound then some candidate else none

private theorem filterMap_filter {L V : Type*}
    (predicate : L → Bool) (emit : L → Option V) (items : List L) :
    (items.filter predicate).filterMap emit =
      items.filterMap (fun item => if predicate item then emit item else none) := by
  induction items with
  | nil => rfl
  | cons item rest ih =>
      cases h : predicate item with
      | false => simp [h, ih]
      | true =>
          cases he : emit item <;> simp [h, he, ih]

theorem bucket_matches_full {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (trace modulus leftMod rightMod bound right : Int)
    (lefts : List Int) :
    (collisionBucket q g1 g2 lefts right).filterMap
      (boundedEmit trace modulus leftMod rightMod bound right) =
      lefts.filterMap
        (fun left => matchedCandidate q g1 g2 trace modulus
          leftMod rightMod bound left right) := by
  unfold collisionBucket
  rw [filterMap_filter]
  apply List.filterMap_congr
  intro left _
  by_cases collision : q - left • g1 = right • g2
  · simp [collision, boundedEmit, matchedCandidate]
  · simp [collision, matchedCandidate]

def seaBudgetedScan {G : Type*} [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (trace modulus leftMod rightMod bound : Int)
    (lefts rights : List Int) (budget : Nat) : Option (List Int) :=
  if lefts.length + rights.length > budget then none
  else boundedScan budget lefts.length
    (collisionBucket q g1 g2 lefts)
    (boundedEmit trace modulus leftMod rightMod bound) rights

/-- All budget-aborted paths return `none`.  A `some` result is exactly
the unbounded full-point scan, with no omitted left collision or right
representative. -/
theorem seaBudgetedScan_some_eq_full {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (trace modulus leftMod rightMod bound : Int)
    (lefts rights : List Int) (budget : Nat) (results : List Int)
    (returned : seaBudgetedScan q g1 g2 trace modulus leftMod
      rightMod bound lefts rights budget = some results) :
    results = fullMatches q g1 g2 trace modulus leftMod rightMod
      bound lefts rights := by
  unfold seaBudgetedScan at returned
  split at returned
  · simp at returned
  · have complete := boundedScan_some_is_complete budget lefts.length
      (collisionBucket q g1 g2 lefts)
      (boundedEmit trace modulus leftMod rightMod bound) rights
      results returned
    rw [complete]
    unfold fullMatches
    apply List.flatMap_congr
    intro right _
    exact bucket_matches_full q g1 g2 trace modulus leftMod
      rightMod bound right lefts

/-- A budgeted scan may stop without an answer.  If it does return a
singleton, the paired true-trace witness from the source combination
lists makes that answer exact. -/
theorem returned_singleton_is_actual {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (point : G) (field actual trace modulus leftMod rightMod bound : Int)
    (leftValues rightValues : List Int)
    (leftInverse rightInverse : Int)
    (witness : ∃ leftValue ∈ leftValues, ∃ rightValue ∈ rightValues,
      SEAControllerCombinationCollision.SourceCollision point field actual
        trace modulus leftMod rightMod leftValue rightValue
          leftInverse rightInverse)
    (lower : -bound ≤ actual) (upper : actual ≤ bound)
    (budget : Nat) (results : List Int) (selected : Int)
    (returned : seaBudgetedScan
      ((field + 1 - trace) • point)
      ((modulus * rightMod) • point)
      ((modulus * leftMod) • point)
      trace modulus leftMod rightMod bound
      (leftRepresentatives leftValues trace modulus rightMod
        leftInverse leftMod)
      (rightRepresentatives rightValues trace modulus leftMod
        rightInverse rightMod) budget = some results)
    (unique : results.toFinset = {selected}) :
    selected = actual := by
  have complete := seaBudgetedScan_some_eq_full _ _ _ trace modulus
    leftMod rightMod bound _ _ budget results returned
  have included := full_scan_contains_true_from_lists point field actual
    trace modulus leftMod rightMod bound leftValues rightValues
    leftInverse rightInverse witness lower upper
  have resultMember : actual ∈ results := by
    rw [complete]
    exact included
  exact unique_complete_scan_is_actual actual selected results
    resultMember unique

end Cryptopals.SEAControllerBudgetedScan
