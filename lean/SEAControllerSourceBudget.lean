import SEAControllerGroupPrecheck
import SEAControllerBudgetedScan
import SEAControllerBucketTable
import SEAControllerEarlyReturn

set_option autoImplicit false

/-! The source-shaped balanced grouping, CRT lists, signed indices,
and bounded full-point scan composed into one pure controller. -/
namespace Cryptopals.SEAControllerSourceBudget

open SEAControllerGroupPrecheck SEAControllerCombinationList
open SEAControllerMatchScan SEAControllerBudgetedScan
open SEAControllerBucketTable
open SEAControllerEarlyReturn

abbrev leftGroup (observations : List SEAControllerFallback.Observation) :=
  (distribute observations).left

abbrev rightGroup (observations : List SEAControllerFallback.Observation) :=
  (distribute observations).right

def sourceBudgetedResults {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (field trace modulus bound : Int)
    (observations : List SEAControllerFallback.Observation)
    (groupInverse : Int → Int → Int)
    (leftInverse rightInverse : Int) (budget : Nat) : Option (List Int) :=
  let state := distribute observations
  let leftOutput := combinations groupInverse state.left 1 [0]
  let rightOutput := combinations groupInverse state.right 1 [0]
  tableBudgetedScan
    ((field + 1 - trace) • point)
    ((modulus * rightOutput.1) • point)
    ((modulus * leftOutput.1) • point)
    trace modulus leftOutput.1 rightOutput.1 bound
    (leftRepresentatives leftOutput.2 trace modulus rightOutput.1
      leftInverse leftOutput.1)
    (rightRepresentatives rightOutput.2 trace modulus leftOutput.1
      rightInverse rightOutput.1) budget

theorem source_budgeted_some_eq_complete
    {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (field trace modulus bound : Int)
    (observations : List SEAControllerFallback.Observation)
    (groupInverse : Int → Int → Int)
    (leftInverse rightInverse : Int) (budget : Nat)
    (results : List Int)
    (returned : sourceBudgetedResults point field trace modulus bound
      observations groupInverse leftInverse rightInverse budget =
        some results) :
    let state := distribute observations
    results = sourceResults point field trace modulus bound
      state.left state.right groupInverse leftInverse rightInverse := by
  dsimp only
  exact table_budgeted_some_eq_full
    ((field + 1 - trace) • point)
    ((modulus * (combinations groupInverse
      (distribute observations).right 1 [0]).1) • point)
    ((modulus * (combinations groupInverse
      (distribute observations).left 1 [0]).1) • point)
    trace modulus
    (combinations groupInverse (distribute observations).left 1 [0]).1
    (combinations groupInverse (distribute observations).right 1 [0]).1
    bound _ _ budget results returned

theorem source_precheck_rejection_returns_none
    {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (field trace modulus bound : Int)
    (observations : List SEAControllerFallback.Observation)
    (groupInverse : Int → Int → Int)
    (leftInverse rightInverse : Int) (budget : Nat)
    (rejected :
      (distribute observations).leftCount +
        2 * (distribute observations).rightCount > budget) :
    sourceBudgetedResults point field trace modulus bound observations
      groupInverse leftInverse rightInverse budget = none := by
  have listGuard :=
    (source_precheck_rejects_iff_list_guard observations groupInverse
      trace modulus leftInverse rightInverse budget).mp rejected
  simp [sourceBudgetedResults, tableBudgetedScan, listGuard]

/-- A budgeted singleton returned after the source's balanced grouping
is the actual trace. Group validity, CRT inverses, and the curve-order
equation remain explicit premises, while the budget abort cannot
produce a partial uniqueness certificate. -/
theorem source_budgeted_singleton_actual
    {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (field actual trace modulus bound : Int)
    (observations : List SEAControllerFallback.Observation)
    (groupInverse : Int → Int → Int)
    (leftInverse rightInverse : Int)
    (leftValid : ValidGroup actual groupInverse
      (leftGroup observations) 1)
    (rightValid : ValidGroup actual groupInverse
      (rightGroup observations) 1)
    (modulusPositive : 0 < modulus)
    (leftPositive : 0 <
      (combinations groupInverse (leftGroup observations) 1 [0]).1)
    (rightPositive : 0 <
      (combinations groupInverse (rightGroup observations) 1 [0]).1)
    (traceNonnegative : 0 ≤ trace) (traceUnder : trace < modulus)
    (coprimeLeft : modulus.natAbs.Coprime
      (combinations groupInverse (leftGroup observations) 1 [0]).1.natAbs)
    (coprimeRight :
      (modulus * (combinations groupInverse
        (leftGroup observations) 1 [0]).1).natAbs.Coprime
        (combinations groupInverse
          (rightGroup observations) 1 [0]).1.natAbs)
    (leftInverseCorrect :
      (modulus * (combinations groupInverse
        (rightGroup observations) 1 [0]).1) * leftInverse
        ≡ 1 [ZMOD (combinations groupInverse
          (leftGroup observations) 1 [0]).1])
    (rightInverseCorrect :
      (modulus * (combinations groupInverse
        (leftGroup observations) 1 [0]).1) * rightInverse
        ≡ 1 [ZMOD (combinations groupInverse
          (rightGroup observations) 1 [0]).1])
    (baseCorrect : actual % modulus = trace % modulus)
    (wide : 2 * bound < modulus *
      (combinations groupInverse (leftGroup observations) 1 [0]).1 *
      (combinations groupInverse (rightGroup observations) 1 [0]).1)
    (lower : -bound ≤ actual) (upper : actual ≤ bound)
    (order : (field + 1 - actual) • point = 0)
    (budget : Nat) (results : List Int) (selected : Int)
    (returned : sourceBudgetedResults point field trace modulus bound
      observations groupInverse leftInverse rightInverse budget =
        some results)
    (unique : results.toFinset = {selected}) :
    selected = actual := by
  have complete := source_budgeted_some_eq_complete point field trace
    modulus bound observations groupInverse leftInverse rightInverse
    budget results returned
  apply unique_source_scan_returns_actual point field actual trace modulus
    bound (leftGroup observations) (rightGroup observations)
    groupInverse leftInverse rightInverse leftValid rightValid
    modulusPositive leftPositive rightPositive traceNonnegative traceUnder
    coprimeLeft coprimeRight leftInverseCorrect rightInverseCorrect
    baseCorrect wide lower upper order selected
  rw [← complete]
  exact unique

end Cryptopals.SEAControllerSourceBudget
