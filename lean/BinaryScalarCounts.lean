import BinaryScalarLoop

set_option autoImplicit false

/-! Instrument the same scalar loop, counting every doubling and selected
addition, including the final doubling. The exact count accompanies the
computed result; no supplied trace or iteration bound is required. -/
namespace Cryptopals.BinaryScalarCounts

open Cryptopals.BinaryScalarLoop

def counted {R : Type*} (add : R → R → Except Unit R) (scalar : Nat) (accumulator addend : R) :
    Except Unit (R × (Nat × Nat)) :=
  if zero : scalar = 0 then .ok (accumulator, 0, 0) else do
    let updated ← if scalar % 2 = 1 then add accumulator addend else .ok accumulator
    let doubled ← add addend addend
    let later ← counted add (scalar / 2) updated doubled
    return (later.1, later.2.1 + 1, later.2.2 + 1 + scalar % 2)
termination_by scalar
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

theorem counted_exact {G R : Type*} [AddCommGroup G]
    (encode : G → R) (add : R → R → Except Unit R)
    (law : ∀ left right, add (encode left) (encode right) = .ok (encode (left + right)))
    (scalar : Nat) (accumulator addend : G) :
    counted add scalar (encode accumulator) (encode addend) =
      .ok (encode (accumulator + scalar • addend), counts scalar) := by
  induction scalar using Nat.strong_induction_on generalizing accumulator addend with
  | h scalar ih =>
      rw [counted, counts]
      split
      next zero => simp only [zero, zero_nsmul, add_zero]
      next nonzero =>
        have smaller : scalar / 2 < scalar := Nat.div_lt_self (Nat.pos_of_ne_zero nonzero) (by decide)
        by_cases odd : scalar % 2 = 1
        · simp only [ite_eq_left odd, law]
          change ((counted add (scalar / 2) (encode (accumulator + addend)) (encode (addend + addend))).bind
            (fun later => .ok (later.1, later.2.1 + 1, later.2.2 + 1 + scalar % 2))) = _
          rw [ih (scalar / 2) smaller (accumulator + addend) (addend + addend)]
          have scalarSplit : scalar = scalar / 2 + scalar / 2 + 1 := by omega
          have same : (accumulator + addend) + (scalar / 2) • (addend + addend) = accumulator + scalar • addend := by
            calc
              _ = accumulator + (scalar / 2 + scalar / 2 + 1) • addend := by
                rw [nsmul_add, add_nsmul, add_nsmul, one_nsmul]
                abel
              _ = _ := by rw [← scalarSplit]
          simp only [Except.bind, same]
        · simp only [ite_eq_right odd, law]
          change ((counted add (scalar / 2) (encode accumulator) (encode (addend + addend))).bind
            (fun later => .ok (later.1, later.2.1 + 1, later.2.2 + 1 + scalar % 2))) = _
          rw [ih (scalar / 2) smaller accumulator (addend + addend)]
          have scalarSplit : scalar = scalar / 2 + scalar / 2 := by omega
          have same : accumulator + (scalar / 2) • (addend + addend) = accumulator + scalar • addend := by
            rw [nsmul_add, ← add_nsmul, ← scalarSplit]
          simp only [Except.bind, same]

theorem counted_value {G R : Type*} [AddCommGroup G]
    (encode : G → R) (add : R → R → Except Unit R)
    (law : ∀ left right, add (encode left) (encode right) = .ok (encode (left + right)))
    (scalar : Nat) (accumulator addend : G) :
    (counted add scalar (encode accumulator) (encode addend)).map Prod.fst =
      loop add scalar (encode accumulator) (encode addend) := by
  rw [counted_exact encode add law, loop_exact encode add law]
  rfl

theorem counted_budget {G R : Type*} [AddCommGroup G]
    (encode : G → R) (add : R → R → Except Unit R)
    (law : ∀ left right, add (encode left) (encode right) = .ok (encode (left + right)))
    (scalar : Nat) (accumulator addend : G) :
    ∃ calls ≤ 2 * scalar.size,
      counted add scalar (encode accumulator) (encode addend) =
        .ok (encode (accumulator + scalar • addend), scalar.size, calls) := by
  refine ⟨(counts scalar).2, counts_logarithmic scalar, ?_⟩
  rw [counted_exact encode add law]
  congr 2
  exact (Prod.eta (counts scalar)).symm.trans (congrArg (fun rounds => (rounds, (counts scalar).2)) (counts_iterations scalar))

end Cryptopals.BinaryScalarCounts
