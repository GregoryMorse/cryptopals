import SEAControllerSourceBudget

set_option autoImplicit false

/-! A finite, source-shaped work bound for the full-point bucket scan.
The bound deliberately counts every collision, including a bucket with
all left representatives at the same point. -/
namespace Cryptopals.SEAControllerBudgetSufficiency

open SEAControllerBudgetedScan SEAControllerBucketTable SEAControllerMatchScan
open SEAControllerSourceBudget SEAControllerGroupPrecheck
open SEAControllerCombinationList SEAControllerEarlyReturn

theorem scanBucket_sufficient {L V : Type*}
    (budget work : Nat) (emit : L → Option V) (lefts : List L)
    (enough : work + lefts.length ≤ budget) :
    scanBucket budget work emit lefts =
      some (work + lefts.length, lefts.filterMap emit) := by
  induction lefts generalizing work with
  | nil => simp [scanBucket]
  | cons left rest ih =>
      have room : work ≠ budget := by simp at enough; omega
      have restEnough : work + 1 + rest.length ≤ budget := by
        simpa [List.length_cons, Nat.add_assoc, Nat.add_comm,
          Nat.add_left_comm] using enough
      simp only [scanBucket, room, ↓reduceIte]
      rw [ih (work + 1) restEnough]
      cases h : emit left <;> simp [h, Nat.add_comm,
        Nat.add_left_comm]

def totalWork {R L : Type*} (bucket : R → List L) : List R → Nat
  | [] => 0
  | right :: rest => 1 + (bucket right).length + totalWork bucket rest

theorem scanRights_sufficient {R L V : Type*}
    (budget work : Nat) (bucket : R → List L)
    (emit : R → L → Option V) (rights : List R)
    (enough : work + totalWork bucket rights ≤ budget) :
    scanRights budget work bucket emit rights =
      some (work + totalWork bucket rights,
        rights.flatMap (fun right => (bucket right).filterMap (emit right))) := by
  induction rights generalizing work with
  | nil => simp [scanRights, totalWork]
  | cons right rest ih =>
      have room : work ≠ budget := by simp [totalWork] at enough; omega
      have headEnough : work + 1 + (bucket right).length ≤ budget := by
        simp [totalWork] at enough
        omega
      have tailEnough : work + 1 + (bucket right).length +
          totalWork bucket rest ≤ budget := by
        simpa [totalWork, Nat.add_assoc, Nat.add_comm,
          Nat.add_left_comm] using enough
      simp only [scanRights, room, ↓reduceIte]
      rw [scanBucket_sufficient budget (work + 1) (emit right)
        (bucket right) headEnough]
      simp only [Bind.bind, Option.bind]
      rw [ih (work + 1 + (bucket right).length) tailEnough]
      simp [totalWork, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]

theorem totalWork_le_cartesian {R L : Type*}
    (bucket : R → List L) (rights : List R) (leftLimit : Nat)
    (limited : ∀ right ∈ rights, (bucket right).length ≤ leftLimit) :
    totalWork bucket rights ≤ rights.length * (leftLimit + 1) := by
  induction rights with
  | nil => simp [totalWork]
  | cons right rest ih =>
      have head := limited right (by simp)
      have tail : ∀ r ∈ rest, (bucket r).length ≤ leftLimit := by
        intro r member
        exact limited r (by simp [member])
      have restBound := ih tail
      simp only [totalWork, List.length_cons, Nat.add_mul, one_mul]
      omega

theorem tableBudgetedScan_sufficient {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (trace modulus leftMod rightMod bound : Int)
    (lefts rights : List Int) (budget : Nat)
    (enough : lefts.length + rights.length * (lefts.length + 1) ≤ budget) :
    tableBudgetedScan q g1 g2 trace modulus leftMod rightMod bound
      lefts rights budget =
        some (fullMatches q g1 g2 trace modulus leftMod rightMod
          bound lefts rights) := by
  have bucketLimited : ∀ right ∈ rights,
      (pointBuckets q g1 lefts (right • g2)).length ≤ lefts.length := by
    intro right _
    rw [pointBuckets_lookup]
    exact List.length_filter_le _ _
  have workBound := totalWork_le_cartesian
    (fun right => pointBuckets q g1 lefts (right • g2))
    rights lefts.length bucketLimited
  have initialGuard : ¬ lefts.length + rights.length > budget := by
    have h : rights.length ≤ rights.length * (lefts.length + 1) := by
      nlinarith
    omega
  have scanEnough : lefts.length + totalWork
      (fun right => pointBuckets q g1 lefts (right • g2)) rights ≤ budget := by
    omega
  simp only [tableBudgetedScan, initialGuard, ↓reduceIte, boundedScan]
  rw [scanRights_sufficient budget lefts.length
    (fun right => pointBuckets q g1 lefts (right • g2))
    (boundedEmit trace modulus leftMod rightMod bound) rights scanEnough]
  simpa only [Option.map_some, Prod.snd] using
    congrArg some (pointBuckets_scan_eq_full q g1 g2 trace modulus
      leftMod rightMod bound lefts rights)

def sourceWorstCaseBudget (trace modulus : Int)
    (observations : List SEAControllerFallback.Observation)
    (groupInverse : Int → Int → Int)
    (leftInverse rightInverse : Int) : Nat :=
  let state := distribute observations
  let leftOutput := combinations groupInverse state.left 1 [0]
  let rightOutput := combinations groupInverse state.right 1 [0]
  let lefts := leftRepresentatives leftOutput.2 trace modulus
    rightOutput.1 leftInverse leftOutput.1
  let rights := rightRepresentatives rightOutput.2 trace modulus
    leftOutput.1 rightInverse rightOutput.1
  lefts.length + rights.length * (lefts.length + 1)

/-- The fully source-shaped two-list controller completes with this
conservative finite budget, regardless of point order or collisions. -/
theorem source_worst_case_budget_completes
    {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (field trace modulus bound : Int)
    (observations : List SEAControllerFallback.Observation)
    (groupInverse : Int → Int → Int)
    (leftInverse rightInverse : Int) :
    sourceBudgetedResults point field trace modulus bound observations
      groupInverse leftInverse rightInverse
      (sourceWorstCaseBudget trace modulus observations groupInverse
        leftInverse rightInverse) =
    some (sourceResults point field trace modulus bound
      (distribute observations).left (distribute observations).right
      groupInverse leftInverse rightInverse) := by
  simp only [sourceBudgetedResults, sourceWorstCaseBudget, sourceResults]
  exact tableBudgetedScan_sufficient
    ((field + 1 - trace) • point)
    ((modulus * (combinations groupInverse
      (distribute observations).right 1 [0]).1) • point)
    ((modulus * (combinations groupInverse
      (distribute observations).left 1 [0]).1) • point)
    trace modulus
    (combinations groupInverse (distribute observations).left 1 [0]).1
    (combinations groupInverse (distribute observations).right 1 [0]).1
    bound _ _ _ (le_refl _)

end Cryptopals.SEAControllerBudgetSufficiency
