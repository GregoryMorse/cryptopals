import RSA61AdmissionAdminBitWork

set_option autoImplicit false
set_option Elab.async false

/-! Counted companion for the complete product/filter pair-list build.
Every unfiltered pair is charged for its two word references, comparison,
filter decision and bounded list administration. -/
namespace Cryptopals.RSA61PairBuildBitWork

open GeneratedRSA61Search
open GeneratedRSA61SelectedGcd
open GeneratedRSA61FactorCover
open RSA61ScanProductBitWork

def pairUnit (pair : Nat × Nat) : Nat :=
  pair.1.size + pair.2.size + 1 + 67

def pairBuildCounted (pool : List Nat) : List (Nat × Nat) × Nat :=
  let pairs := pool.product pool
  (pairs.filter (fun pair => decide (pair.1 < pair.2)),
    (pairs.map pairUnit).sum)

theorem pair_build_value (pool : List Nat) :
    (pairBuildCounted pool).1 = pairScan pool := by
  rfl

theorem pair_build_cost_eq (pool : List Nat) :
    (pairBuildCounted pool).2 = ((pool.product pool).map pairUnit).sum := by
  rfl

theorem pair_unit_le (pair : Nat × Nat)
    (first : pair.1 < 60001) (second : pair.2 < 60001) :
    pairUnit pair ≤ 100 := by
  have firstWidth : pair.1 < 2 ^ 16 := by omega
  have secondWidth : pair.2 < 2 ^ 16 := by omega
  have firstSize : pair.1.size ≤ 16 := Nat.size_le.mpr firstWidth
  have secondSize : pair.2.size ≤ 16 := Nat.size_le.mpr secondWidth
  unfold pairUnit
  omega

theorem p_pair_unit (pair : Nat × Nat)
    (inside : pair ∈ poolP.product poolP) : pairUnit pair ≤ 100 := by
  obtain ⟨firstIn, secondIn⟩ := List.mem_product.mp inside
  have first := primesIn_bounds 57500 1001 pair.1 firstIn
  have second := primesIn_bounds 57500 1001 pair.2 secondIn
  exact pair_unit_le pair (by omega) (by omega)

theorem q_pair_unit (pair : Nat × Nat)
    (inside : pair ∈ poolQ.product poolQ) : pairUnit pair ≤ 100 := by
  obtain ⟨firstIn, secondIn⟩ := List.mem_product.mp inside
  have first := primesIn_bounds 59000 1001 pair.1 firstIn
  have second := primesIn_bounds 59000 1001 pair.2 secondIn
  exact pair_unit_le pair (by omega) (by omega)

theorem p_pair_build_work_le :
    (pairBuildCounted poolP).2 ≤ 1001 * 1001 * 100 := by
  have charged := sum_price_le (poolP.product poolP) pairUnit 100 p_pair_unit
  have poolCap : poolP.length ≤ 1001 := pool_length_le 57500 1001
  have length : poolP.length * poolP.length ≤ 1001 * 1001 :=
    Nat.mul_le_mul poolCap poolCap
  have prodLength : (poolP.product poolP).length = poolP.length * poolP.length :=
    List.length_product poolP poolP
  rw [prodLength] at charged
  calc
    (pairBuildCounted poolP).2 = ((poolP.product poolP).map pairUnit).sum := pair_build_cost_eq poolP
    _ ≤ 1001 * 1001 * 100 := charged.trans (Nat.mul_le_mul_right 100 length)

theorem q_pair_build_work_le :
    (pairBuildCounted poolQ).2 ≤ 1001 * 1001 * 100 := by
  have charged := sum_price_le (poolQ.product poolQ) pairUnit 100 q_pair_unit
  have poolCap : poolQ.length ≤ 1001 := pool_length_le 59000 1001
  have length : poolQ.length * poolQ.length ≤ 1001 * 1001 :=
    Nat.mul_le_mul poolCap poolCap
  have prodLength : (poolQ.product poolQ).length = poolQ.length * poolQ.length :=
    List.length_product poolQ poolQ
  rw [prodLength] at charged
  calc
    (pairBuildCounted poolQ).2 = ((poolQ.product poolQ).map pairUnit).sum := pair_build_cost_eq poolQ
    _ ≤ 1001 * 1001 * 100 := charged.trans (Nat.mul_le_mul_right 100 length)

end Cryptopals.RSA61PairBuildBitWork
