import Mathlib.Tactic

set_option autoImplicit false

/-! Exact word MUL/ADD/ADC arithmetic at an arbitrary radix. The source
schedule adds two low terms separately and adds their carries to the high
product; the full MAC bound proves that neither high update loses a bit. -/
namespace Cryptopals.WordMultiplyAccumulate

def add (radix left right : Nat) : Nat × Nat :=
  ((left + right) % radix, (left + right) / radix)

def product (radix left right : Nat) : Nat × Nat :=
  (left * right % radix, left * right / radix)

def mac (radix left right accumulator incoming : Nat) : Nat × Nat :=
  let multiplied := product radix left right
  let first := add radix accumulator incoming
  let second := add radix first.1 multiplied.1
  let highFirst := (multiplied.2 + first.2) % radix
  let highSecond := (highFirst + second.2) % radix
  (second.1, highSecond)

theorem add_identity (radix left right : Nat) :
    (add radix left right).1 + radix * (add radix left right).2 = left + right :=
  Nat.mod_add_div _ _

theorem product_identity (radix left right : Nat) :
    (product radix left right).1 + radix * (product radix left right).2 = left * right :=
  Nat.mod_add_div _ _

theorem add_bounds (radix left right : Nat) (positive : 0 < radix)
    (hl : left < radix) (hr : right < radix) :
    (add radix left right).1 < radix ∧ (add radix left right).2 ≤ 1 := by
  refine ⟨Nat.mod_lt _ positive, ?_⟩
  have identity := add_identity radix left right
  have remainder := Nat.mod_lt (left + right) positive
  change (left + right) / radix ≤ 1
  have twice : left + right < 2 * radix := by omega
  have quotient : (left + right) / radix < 2 := (Nat.div_lt_iff_lt_mul positive).2 (by omega)
  omega

theorem product_bounds (radix left right : Nat) (positive : 0 < radix)
    (hl : left < radix) (hr : right < radix) :
    (product radix left right).1 < radix ∧ (product radix left right).2 < radix := by
  refine ⟨Nat.mod_lt _ positive, ?_⟩
  apply (Nat.div_lt_iff_lt_mul positive).2
  nlinarith

theorem mac_total_bound (radix left right accumulator incoming : Nat) (positive : 0 < radix)
    (hl : left < radix) (hr : right < radix) (ha : accumulator < radix) (hi : incoming < radix) :
    left * right + accumulator + incoming < radix * radix := by
  have first : left * right ≤ (radix - 1) * (radix - 1) := Nat.mul_le_mul (by omega) (by omega)
  have sub : radix - 1 + 1 = radix := by omega
  nlinarith

theorem mac_high_sum_bound (radix left right accumulator incoming : Nat) (positive : 0 < radix)
    (hl : left < radix) (hr : right < radix) (ha : accumulator < radix) (hi : incoming < radix) :
    (product radix left right).2 + (add radix accumulator incoming).2 +
      (add radix (add radix accumulator incoming).1 (product radix left right).1).2 < radix := by
  have multiplied := product_identity radix left right
  have first := add_identity radix accumulator incoming
  have second := add_identity radix (add radix accumulator incoming).1 (product radix left right).1
  have bounded := mac_total_bound radix left right accumulator incoming positive hl hr ha hi
  have combined :
      (add radix (add radix accumulator incoming).1 (product radix left right).1).1 +
        radix * ((product radix left right).2 + (add radix accumulator incoming).2 +
          (add radix (add radix accumulator incoming).1 (product radix left right).1).2) =
        left * right + accumulator + incoming := by nlinarith
  nlinarith

theorem mac_high_first_bound (radix left right accumulator incoming : Nat) (positive : 0 < radix)
    (hl : left < radix) (hr : right < radix) (ha : accumulator < radix) (hi : incoming < radix) :
    (product radix left right).2 + (add radix accumulator incoming).2 < radix := by
  have bounded := mac_high_sum_bound radix left right accumulator incoming positive hl hr ha hi
  omega

theorem mac_identity (radix left right accumulator incoming : Nat) (positive : 0 < radix)
    (hl : left < radix) (hr : right < radix) (ha : accumulator < radix) (hi : incoming < radix) :
    (mac radix left right accumulator incoming).1 + radix * (mac radix left right accumulator incoming).2 =
      left * right + accumulator + incoming := by
  have firstBound := mac_high_first_bound radix left right accumulator incoming positive hl hr ha hi
  have secondBound := mac_high_sum_bound radix left right accumulator incoming positive hl hr ha hi
  have multiplied := product_identity radix left right
  have first := add_identity radix accumulator incoming
  have second := add_identity radix (add radix accumulator incoming).1 (product radix left right).1
  simp only [mac, Nat.mod_eq_of_lt firstBound, Nat.mod_eq_of_lt secondBound]
  nlinarith

theorem mac_bounds (radix left right accumulator incoming : Nat) (positive : 0 < radix) :
    (mac radix left right accumulator incoming).1 < radix ∧
      (mac radix left right accumulator incoming).2 < radix := by
  constructor
  · exact Nat.mod_lt _ positive
  · exact Nat.mod_lt _ positive

theorem mac_value (radix left right accumulator incoming : Nat) (positive : 0 < radix)
    (hl : left < radix) (hr : right < radix) (ha : accumulator < radix) (hi : incoming < radix) :
    mac radix left right accumulator incoming =
      ((left * right + accumulator + incoming) % radix,
        (left * right + accumulator + incoming) / radix) := by
  have identity := mac_identity radix left right accumulator incoming positive hl hr ha hi
  have bounded := mac_bounds radix left right accumulator incoming positive
  apply Prod.ext
  · rw [← identity, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt bounded.1]
  · rw [← identity, Nat.add_mul_div_left _ _ positive, Nat.div_eq_of_lt bounded.1, Nat.zero_add]

end Cryptopals.WordMultiplyAccumulate
