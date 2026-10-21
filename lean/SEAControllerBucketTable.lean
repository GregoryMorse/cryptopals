import SEAControllerBudgetedScan

set_option autoImplicit false

/-! A pure functional model of the Python/C# full-point dictionary.
Each left representative is appended at its full group-point key.
Lookup retains all colliding entries in source order, even when the
point is infinity or the same key occurs repeatedly. -/
namespace Cryptopals.SEAControllerBucketTable

open SEAControllerBudgetedScan SEAControllerMatchScan

def insert {G : Type*} [DecidableEq G]
    (keyOf : Int → G) (table : G → List Int) (left : Int) :
    G → List Int :=
  fun key => if keyOf left = key then table key ++ [left] else table key

def build {G : Type*} [DecidableEq G]
    (keyOf : Int → G) (lefts : List Int) : G → List Int :=
  lefts.foldl (insert keyOf) (fun _ => [])

theorem foldl_lookup {G : Type*} [DecidableEq G]
    (keyOf : Int → G) (table : G → List Int)
    (lefts : List Int) (key : G) :
    (lefts.foldl (insert keyOf) table) key =
      table key ++ lefts.filter (fun left => decide (keyOf left = key)) := by
  induction lefts generalizing table with
  | nil => simp
  | cons left rest ih =>
      rw [List.foldl_cons, ih]
      by_cases same : keyOf left = key
      · simp [insert, same, List.append_assoc]
      · simp [insert, same]

theorem build_lookup {G : Type*} [DecidableEq G]
    (keyOf : Int → G) (lefts : List Int) (key : G) :
    build keyOf lefts key =
      lefts.filter (fun left => decide (keyOf left = key)) := by
  simpa [build] using foldl_lookup keyOf (fun _ => []) lefts key

def pointBuckets {G : Type*} [AddCommGroup G] [DecidableEq G]
    (q g1 : G) (lefts : List Int) : G → List Int :=
  build (fun left => q - left • g1) lefts

theorem pointBuckets_lookup {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (lefts : List Int) (right : Int) :
    pointBuckets q g1 lefts (right • g2) =
      collisionBucket q g1 g2 lefts right := by
  exact build_lookup (fun left => q - left • g1) lefts (right • g2)

theorem pointBuckets_scan_eq_full {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (trace modulus leftMod rightMod bound : Int)
    (lefts rights : List Int) :
    rights.flatMap (fun right =>
      (pointBuckets q g1 lefts (right • g2)).filterMap
        (boundedEmit trace modulus leftMod rightMod bound right)) =
      fullMatches q g1 g2 trace modulus leftMod rightMod
        bound lefts rights := by
  unfold fullMatches
  apply List.flatMap_congr
  intro right _
  rw [pointBuckets_lookup]
  exact bucket_matches_full q g1 g2 trace modulus leftMod
    rightMod bound right lefts

def tableBudgetedScan {G : Type*} [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (trace modulus leftMod rightMod bound : Int)
    (lefts rights : List Int) (budget : Nat) : Option (List Int) :=
  if lefts.length + rights.length > budget then none
  else boundedScan budget lefts.length
    (fun right => pointBuckets q g1 lefts (right • g2))
    (boundedEmit trace modulus leftMod rightMod bound) rights

theorem tableBudgetedScan_eq_seaBudgetedScan {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (trace modulus leftMod rightMod bound : Int)
    (lefts rights : List Int) (budget : Nat) :
    tableBudgetedScan q g1 g2 trace modulus leftMod rightMod
      bound lefts rights budget =
    seaBudgetedScan q g1 g2 trace modulus leftMod rightMod
      bound lefts rights budget := by
  simp [tableBudgetedScan, seaBudgetedScan, pointBuckets_lookup]

theorem table_budgeted_some_eq_full {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (trace modulus leftMod rightMod bound : Int)
    (lefts rights : List Int) (budget : Nat) (results : List Int)
    (returned : tableBudgetedScan q g1 g2 trace modulus leftMod
      rightMod bound lefts rights budget = some results) :
    results = fullMatches q g1 g2 trace modulus leftMod rightMod
      bound lefts rights := by
  rw [tableBudgetedScan_eq_seaBudgetedScan] at returned
  exact seaBudgetedScan_some_eq_full q g1 g2 trace modulus
    leftMod rightMod bound lefts rights budget results returned

end Cryptopals.SEAControllerBucketTable
