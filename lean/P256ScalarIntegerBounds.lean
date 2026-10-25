import P256ScalarRaw
import P256StandaloneNegField

set_option autoImplicit false

/-! Bounds for the integer caller, including default lookup and every
intermediate. No range, curve or successful group-result premise. -/
namespace Cryptopals.P256ScalarIntegerBounds

open P256PointAlgebra P256TableRaw P256ScalarAlgebra

theorem zero_bound : IntegerBound P256ScalarSelection.zero := by
  change 0 < P256CarryFault.limbModulus ∧ 0 < P256CarryFault.limbModulus ∧ 0 < P256CarryFault.limbModulus
  decide

theorem get_default {V : Type*} (predicate : V → Prop) (values : List V)
    (allValues : ∀ value ∈ values, predicate value) (fallback : V) (fallbackValid : predicate fallback) (index : Nat) :
    predicate (values[index]?.getD fallback) := by
  induction values generalizing index with
  | nil => exact fallbackValid
  | cons head tail ih =>
      cases index with
      | zero => exact allValues head (by simp)
      | succ index => exact ih (fun value member => allValues value (by simp [member])) index

theorem selection_bound (table : List (Point Nat)) (within : ∀ value ∈ table, IntegerBound value) (index : Nat) :
    IntegerBound (P256ScalarSelection.rawSelect table index) := by
  unfold P256ScalarSelection.rawSelect
  split_ifs
  · exact get_default IntegerBound table within _ zero_bound _
  · exact zero_bound

theorem signed_bound (point : Point Nat) (sign : Nat) (within : IntegerBound point) :
    IntegerBound (P256ScalarRaw.signedIntegers point sign) :=
  ⟨within.1, P256StandaloneNegField.value_bound point.y sign within.2.1, within.2.2⟩

theorem operations_closed (table : List (Point Nat)) (within : ∀ value ∈ table, IntegerBound value) :
    OpRel (fun a b => a = b ∧ IntegerBound a) (P256ScalarRaw.integers table) (P256ScalarRaw.integers table) := by
  constructor
  · intro a b related
    exact ⟨congrArg integers.double related.1, double_integer_bound a related.2⟩
  · intro a b c d left right
    exact ⟨congrArg₂ integers.add left.1 right.1, add_integer_bound a b left.2 right.2⟩
  · intro index
    exact ⟨rfl, selection_bound table within index⟩
  · intro a b sign related
    exact ⟨congrArg (fun point => P256ScalarRaw.signedIntegers point sign) related.1, signed_bound a sign related.2⟩
  · intro a b c d condition left right
    change (if condition % P256SimdLane.laneRadix = 0 then b else a) =
      (if condition % P256SimdLane.laneRadix = 0 then d else c) ∧
        IntegerBound (if condition % P256SimdLane.laneRadix = 0 then b else a)
    split_ifs
    · exact ⟨right.1, right.2⟩
    · exact ⟨left.1, left.2⟩

theorem trace_bounds (table : List (Point Nat)) (tableBound : ∀ value ∈ table, IntegerBound value)
    (point : Point Nat) (within : IntegerBound point) (magnitude sign zeroFlag : Nat) :
    TraceRel (fun a b => a = b ∧ IntegerBound a)
      (calculate (P256ScalarRaw.integers table) point magnitude sign zeroFlag)
      (calculate (P256ScalarRaw.integers table) point magnitude sign zeroFlag) :=
  calculate_related _ _ _ (operations_closed table tableBound) point point ⟨rfl, within⟩ magnitude sign zeroFlag

theorem complete_bound (table : List (Point Nat)) (tableBound : ∀ value ∈ table, IntegerBound value)
    (scalar : P256CarryLimb.Words) :
    IntegerBound (P256ScalarSource.compute (P256ScalarRaw.integers table) scalar).point :=
  (P256ScalarSource.complete_related _ _ _ (operations_closed table tableBound) scalar).1.2

end Cryptopals.P256ScalarIntegerBounds
