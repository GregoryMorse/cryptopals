import PolynomialEDFTreeBound63

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFScanCount63

open GF128WordEDF GF128WordPolynomial GF128WordDivision

/-- The same first-match scan as `List.find?`, with an exact count of tested
    entries. The result proof below links it to the executable splitter. -/
def findWithCount {α : Type} (predicate : α → Bool) :
    List α → Option α × Nat
  | [] => (none, 0)
  | value :: rest =>
      if predicate value then (some value, 1)
      else
        let later := findWithCount predicate rest
        (later.1, later.2 + 1)

theorem findWithCount_result {α : Type} (predicate : α → Bool)
    (values : List α) :
    (findWithCount predicate values).1 = values.find? predicate := by
  induction values with
  | nil => rfl
  | cons value rest inductionHypothesis =>
      by_cases accepted : predicate value = true
      · simp [findWithCount, accepted]
      · simp [findWithCount, accepted, inductionHypothesis]

theorem findWithCount_work {α : Type} (predicate : α → Bool)
    (values : List α) :
    (findWithCount predicate values).2 ≤ values.length := by
  induction values with
  | nil => simp [findWithCount]
  | cons value rest inductionHypothesis =>
      by_cases accepted : predicate value = true
      · simp [findWithCount, accepted]
      · simp [findWithCount, accepted]
        omega

def scanWithCount (state : EDFBucket) : Option (Nat × Fin 128) × Nat :=
  findWithCount
    (fun pair => decide
      (1 < (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length ∧
       (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length < (trimWords state.value).length))
    (scanOrder ((trimWords state.value).length - 1))

theorem scanWithCount_result (state : EDFBucket) :
    (scanWithCount state).1 =
      firstProperTraceSplit state.value state.nonempty state.degree := by
  exact findWithCount_result _ _

theorem scanWithCount_work (state : EDFBucket) :
    (scanWithCount state).2 ≤ 128 * (denote state.value).natDegree := by
  have countBound := findWithCount_work
    (fun pair => decide
      (1 < (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length ∧
       (traceSplitWords state.value state.nonempty state.degree
        pair.1 pair.2).length < (trimWords state.value).length))
    (scanOrder ((trimWords state.value).length - 1))
  have lengthEq := canonical_length_eq_degree_add_one
    state.value state.nonempty
  rw [state.canonical] at lengthEq
  have scanSize : (trimWords state.value).length - 1 =
      (denote state.value).natDegree := by
    rw [state.canonical]
    omega
  have listBound := PolynomialEDFTreeBound63.scan_order_length_le
    ((trimWords state.value).length - 1)
  rw [scanSize] at listBound
  rw [scanSize] at countBound
  change (scanWithCount state).2 ≤ 128 * (denote state.value).natDegree
  unfold scanWithCount
  rw [scanSize]
  omega

end Cryptopals.PolynomialEDFScanCount63
