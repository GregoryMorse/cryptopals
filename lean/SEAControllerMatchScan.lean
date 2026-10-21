import SEAControllerCombinationCollision

set_option autoImplicit false

/-! A pure list model of the SEA hosts' full-point bucket scan.  The
dictionary is an optimization of this relation: it must retain every left
entry at each full-point key.  A budget-aborted scan returns no result. -/
namespace Cryptopals.SEAControllerMatchScan

open SEAControllerSignedIndices SEAControllerCombinationCollision

def leftRepresentatives (values : List Int)
    (trace modulus rightMod inverse leftMod : Int) : List Int :=
  values.map fun value =>
    leftIndex value trace (modulus * rightMod) inverse leftMod

def rightRepresentatives (values : List Int)
    (trace modulus leftMod inverse rightMod : Int) : List Int :=
  values.flatMap fun value =>
    let r := rightIndex value trace (modulus * leftMod) inverse rightMod
    [r, r - rightMod]

def matchedCandidate {G : Type*} [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (trace modulus leftMod rightMod bound left right : Int) :
    Option Int :=
  let candidate := trace + modulus * (rightMod * left + leftMod * right)
  if q - left • g1 = right • g2 ∧ -bound ≤ candidate ∧ candidate ≤ bound then
    some candidate
  else none

def fullMatches {G : Type*} [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (trace modulus leftMod rightMod bound : Int)
    (lefts rights : List Int) : List Int :=
  rights.flatMap fun right =>
    lefts.filterMap fun left =>
      matchedCandidate q g1 g2 trace modulus leftMod rightMod bound left right

theorem full_scan_contains_candidate {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (q g1 g2 : G) (trace modulus leftMod rightMod bound left right : Int)
    (lefts rights : List Int)
    (leftMember : left ∈ lefts) (rightMember : right ∈ rights)
    (collision : q - left • g1 = right • g2)
    (lower : -bound ≤ trace + modulus * (rightMod * left + leftMod * right))
    (upper : trace + modulus * (rightMod * left + leftMod * right) ≤ bound) :
    trace + modulus * (rightMod * left + leftMod * right) ∈
      fullMatches q g1 g2 trace modulus leftMod rightMod bound lefts rights := by
  apply List.mem_flatMap.mpr
  refine ⟨right, rightMember, ?_⟩
  apply List.mem_filterMap.mpr
  refine ⟨left, leftMember, ?_⟩
  simp [matchedCandidate, collision, lower, upper]

/-- Both emitted right representatives are present, including their
negative-period translation. -/
theorem right_representatives_contain_pair (values : List Int)
    (trace modulus leftMod inverse rightMod value : Int)
    (member : value ∈ values) :
    let r := rightIndex value trace (modulus * leftMod) inverse rightMod
    r ∈ rightRepresentatives values trace modulus leftMod inverse rightMod ∧
      r - rightMod ∈ rightRepresentatives values trace modulus leftMod inverse rightMod := by
  unfold rightRepresentatives
  constructor <;> apply List.mem_flatMap.mpr <;>
    refine ⟨value, member, ?_⟩ <;> simp

/-- The paired arithmetic/collision witness is inserted by a complete
scan, for either signed right representative. -/
theorem true_trace_in_full_scan {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (point : G) (field actual trace modulus leftMod rightMod bound : Int)
    (leftValues rightValues : List Int)
    (leftValue rightValue leftInverse rightInverse : Int)
    (leftMember : leftValue ∈ leftValues)
    (rightMember : rightValue ∈ rightValues)
    (witness : SourceCollision point field actual trace modulus
      leftMod rightMod leftValue rightValue leftInverse rightInverse)
    (lower : -bound ≤ actual) (upper : actual ≤ bound) :
    actual ∈ fullMatches
      ((field + 1 - trace) • point)
      ((modulus * rightMod) • point)
      ((modulus * leftMod) • point)
      trace modulus leftMod rightMod bound
      (leftRepresentatives leftValues trace modulus rightMod
        leftInverse leftMod)
      (rightRepresentatives rightValues trace modulus leftMod
        rightInverse rightMod) := by
  let left := leftIndex leftValue trace (modulus * rightMod)
    leftInverse leftMod
  let right := rightIndex rightValue trace (modulus * leftMod)
    rightInverse rightMod
  have leftIncluded : left ∈ leftRepresentatives leftValues trace modulus
      rightMod leftInverse leftMod := by
    apply List.mem_map.mpr
    exact ⟨leftValue, leftMember, rfl⟩
  obtain ⟨rightIncluded, negativeIncluded⟩ :=
    right_representatives_contain_pair rightValues trace modulus
      leftMod rightInverse rightMod rightValue rightMember
  rcases witness with ⟨actualEq, collision⟩ | ⟨actualEq, collision⟩
  · rw [actualEq] at lower upper ⊢
    exact full_scan_contains_candidate _ _ _ trace modulus leftMod rightMod
      bound left right _ _ leftIncluded rightIncluded collision
      (by simpa only [left, right] using lower)
      (by simpa only [left, right] using upper)
  · have represented : actual = trace + modulus *
        (rightMod * left + leftMod * (right - rightMod)) := by
      rw [actualEq]
      ring
    rw [represented] at lower upper ⊢
    exact full_scan_contains_candidate _ _ _ trace modulus leftMod rightMod
      bound left (right - rightMod) _ _ leftIncluded negativeIncluded
      collision (by simpa only [left, right] using lower)
      (by simpa only [left, right] using upper)

/-- The existential witness supplied by the proved host-style combination
lists is sufficient for the complete pure bucket scan to include the
actual trace. -/
theorem full_scan_contains_true_from_lists {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (point : G) (field actual trace modulus leftMod rightMod bound : Int)
    (leftValues rightValues : List Int) (leftInverse rightInverse : Int)
    (witness : ∃ leftValue ∈ leftValues, ∃ rightValue ∈ rightValues,
      SourceCollision point field actual trace modulus leftMod rightMod
        leftValue rightValue leftInverse rightInverse)
    (lower : -bound ≤ actual) (upper : actual ≤ bound) :
    actual ∈ fullMatches
      ((field + 1 - trace) • point)
      ((modulus * rightMod) • point)
      ((modulus * leftMod) • point)
      trace modulus leftMod rightMod bound
      (leftRepresentatives leftValues trace modulus rightMod
        leftInverse leftMod)
      (rightRepresentatives rightValues trace modulus leftMod
        rightInverse rightMod) := by
  obtain ⟨leftValue, leftMember, rightValue, rightMember, paired⟩ := witness
  exact true_trace_in_full_scan point field actual trace modulus leftMod
    rightMod bound leftValues rightValues leftValue rightValue
    leftInverse rightInverse leftMember rightMember paired lower upper

/-- A singleton set returned from a complete scan must be the actual
trace, since the latter is in the set.  The host's `None` budget path is
not a singleton return. -/
theorem unique_complete_scan_is_actual (actual selected : Int)
    (results : List Int) (included : actual ∈ results)
    (unique : results.toFinset = {selected}) : selected = actual := by
  have member : actual ∈ results.toFinset := List.mem_toFinset.mpr included
  have equal : actual = selected := by simpa [unique] using member
  exact equal.symm

end Cryptopals.SEAControllerMatchScan
