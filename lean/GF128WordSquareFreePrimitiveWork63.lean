import GF128WordSquareFree

set_option autoImplicit false

namespace Cryptopals.GF128WordSquareFreePrimitiveWork63

open GF128WordSquareFree

/-- Charge each consumed coefficient-list cell and each output cons cell of
    the characteristic-two derivative recursion. -/
def rawDerivativeWithWork :
    List GF128WordSquareFree.Word → List GF128WordSquareFree.Word × Nat
  | [] => ([], 0)
  | [_] => ([], 1)
  | _ :: odd :: rest =>
      let later := rawDerivativeWithWork rest
      (odd :: 0 :: later.1, 4 + later.2)

theorem raw_derivative_with_work_result
    (value : List GF128WordSquareFree.Word) :
    (rawDerivativeWithWork value).1 = rawDerivative value := by
  match value with
  | [] => rfl
  | [_] => rfl
  | _ :: _ :: rest =>
      simp only [rawDerivativeWithWork, rawDerivative]
      rw [raw_derivative_with_work_result rest]
termination_by value.length

theorem raw_derivative_with_work_le
    (value : List GF128WordSquareFree.Word) :
    (rawDerivativeWithWork value).2 ≤ 2 * value.length := by
  match value with
  | [] => decide
  | [_] => simp [rawDerivativeWithWork]
  | _ :: _ :: rest =>
      have later := raw_derivative_with_work_le rest
      simp only [rawDerivativeWithWork, List.length_cons]
      omega
termination_by value.length

theorem raw_derivative_length_le
    (value : List GF128WordSquareFree.Word) :
    (rawDerivative value).length ≤ value.length := by
  match value with
  | [] => decide
  | [_] => simp [rawDerivative]
  | _ :: _ :: rest =>
      have later := raw_derivative_length_le rest
      simp only [rawDerivative, List.length_cons]
      omega
termination_by value.length

/-- The canonical trim visits every input cell and constructs at most one
    output cell for it. -/
def trimWithWork :
    List GF128WordSquareFree.Word → List GF128WordSquareFree.Word × Nat
  | [] => ([], 0)
  | coefficient :: rest =>
      let later := trimWithWork rest
      if coefficient = 0 ∧ later.1 = [] then
        ([], later.2 + 1)
      else
        (coefficient :: later.1, later.2 + 2)

theorem trim_with_work_result
    (value : List GF128WordSquareFree.Word) :
    (trimWithWork value).1 = GF128WordPolynomial.trimWords value := by
  match value with
  | [] => rfl
  | coefficient :: rest =>
      have later := trim_with_work_result rest
      simp only [trimWithWork, GF128WordPolynomial.trimWords]
      rw [later]
      split <;> rfl

theorem trim_with_work_le
    (value : List GF128WordSquareFree.Word) :
    (trimWithWork value).2 ≤ 2 * value.length := by
  match value with
  | [] => decide
  | coefficient :: rest =>
      have later := trim_with_work_le rest
      simp only [trimWithWork, List.length_cons]
      split <;> omega
termination_by value.length

/-- The actual derivative route includes the final canonical trim. -/
def derivativeWithWork (value : List GF128WordSquareFree.Word) :
    List GF128WordSquareFree.Word × Nat :=
  let raw := rawDerivativeWithWork value
  let trimmed := trimWithWork raw.1
  (trimmed.1, raw.2 + trimmed.2)

theorem derivative_with_work_result
    (value : List GF128WordSquareFree.Word) :
    (derivativeWithWork value).1 = derivativeWords value := by
  simp only [derivativeWithWork, derivativeWords,
    trim_with_work_result, raw_derivative_with_work_result]

theorem derivative_with_work_le
    (value : List GF128WordSquareFree.Word) :
    (derivativeWithWork value).2 ≤ 4 * value.length := by
  have rawBound := raw_derivative_with_work_le value
  have trimBound := trim_with_work_le (rawDerivativeWithWork value).1
  have rawLength := raw_derivative_length_le value
  rw [raw_derivative_with_work_result] at trimBound
  change (rawDerivativeWithWork value).2 +
    (trimWithWork (rawDerivativeWithWork value).1).2 ≤
      4 * value.length
  rw [raw_derivative_with_work_result]
  omega

/-- The counted square iterator returns the exact executable field word. -/
def squareIterWithWork : Nat → GF128WordSquareFree.Word →
    GF128WordSquareFree.Word × Nat
  | 0, value => (value, 0)
  | steps + 1, value =>
      let later := squareIterWithWork steps (GF128Bit.multiply value value)
      (later.1, later.2 + 1)

theorem square_iter_with_work_result (steps : Nat)
    (value : GF128WordSquareFree.Word) :
    (squareIterWithWork steps value).1 = GF128Bit.squareIter steps value := by
  induction steps generalizing value with
  | zero => rfl
  | succ steps ih =>
      simp only [squareIterWithWork, GF128Bit.squareIter]
      exact ih _

theorem square_iter_with_work_count (steps : Nat)
    (value : GF128WordSquareFree.Word) :
    (squareIterWithWork steps value).2 = steps := by
  induction steps generalizing value with
  | zero => rfl
  | succ steps ih =>
      simp only [squareIterWithWork, ih]

/-- Charge the 127 word squarings for each kept coefficient, plus source
    and destination list cells. A terminal singleton visits and constructs
    one cell; a two-cell step visits two and constructs one. -/
def squareRootWithWork :
    List GF128WordSquareFree.Word → List GF128WordSquareFree.Word × Nat
  | [] => ([], 0)
  | [even] =>
      let root := squareIterWithWork 127 even
      ([root.1], root.2 + 2)
  | even :: _ :: rest =>
      let root := squareIterWithWork 127 even
      let later := squareRootWithWork rest
      (root.1 :: later.1, root.2 + 3 + later.2)

theorem square_root_with_work_result
    (value : List GF128WordSquareFree.Word) :
    (squareRootWithWork value).1 = squareRootWords value := by
  match value with
  | [] => rfl
  | [_] =>
      simp only [squareRootWithWork, squareRootWords,
        square_iter_with_work_result]
  | _ :: _ :: rest =>
      simp only [squareRootWithWork, squareRootWords,
        square_iter_with_work_result]
      rw [square_root_with_work_result rest]
termination_by value.length

theorem square_root_with_work_le
    (value : List GF128WordSquareFree.Word) :
    (squareRootWithWork value).2 ≤
      130 * ((value.length + 1) / 2) := by
  match value with
  | [] => decide
  | [_] =>
      simp only [squareRootWithWork, square_iter_with_work_count,
        List.length_cons, List.length_nil]
      omega
  | _ :: _ :: rest =>
      have later := square_root_with_work_le rest
      simp only [squareRootWithWork, square_iter_with_work_count,
        List.length_cons] at *
      omega
termination_by value.length

theorem square_root_length_le_ceil
    (value : List GF128WordSquareFree.Word) :
    (squareRootWords value).length ≤ (value.length + 1) / 2 := by
  match value with
  | [] => decide
  | [_] => simp [squareRootWords]
  | _ :: _ :: rest =>
      have later := square_root_length_le_ceil rest
      simp only [squareRootWords, List.length_cons] at *
      omega
termination_by value.length

/-- The square-free recursion trims its coefficient-wise square root. -/
def squareRootTrimWithWork (value : List GF128WordSquareFree.Word) :
    List GF128WordSquareFree.Word × Nat :=
  let rooted := squareRootWithWork value
  let trimmed := trimWithWork rooted.1
  (trimmed.1, rooted.2 + trimmed.2)

theorem square_root_trim_with_work_result
    (value : List GF128WordSquareFree.Word) :
    (squareRootTrimWithWork value).1 =
      GF128WordPolynomial.trimWords (squareRootWords value) := by
  simp only [squareRootTrimWithWork, trim_with_work_result,
    square_root_with_work_result]

theorem square_root_trim_with_work_le
    (value : List GF128WordSquareFree.Word) :
    (squareRootTrimWithWork value).2 ≤
      132 * ((value.length + 1) / 2) := by
  have rootBound := square_root_with_work_le value
  have trimBound := trim_with_work_le (squareRootWithWork value).1
  have rootLength := square_root_length_le_ceil value
  rw [square_root_with_work_result] at trimBound
  change (squareRootWithWork value).2 +
    (trimWithWork (squareRootWithWork value).1).2 ≤
      132 * ((value.length + 1) / 2)
  rw [square_root_with_work_result]
  omega

end Cryptopals.GF128WordSquareFreePrimitiveWork63
