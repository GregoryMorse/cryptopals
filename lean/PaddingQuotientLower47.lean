import PaddingCanonicalHistory47

set_option autoImplicit false

namespace Cryptopals.PaddingQuotientLower47

open PaddingIntervals PaddingRefinementWork47

/-- A family with the same modulus-to-prefix ratio as the standard fixed
    prefix-width domain. -/
def edgeModulus (b : Int) : Int := 65536 * b + 1
def edgeMultiplier (b : Int) : Int := edgeModulus b - 32767
def edgeInterval (b : Int) : Interval := (2 * b, 3 * b - 1)

theorem edge_multiplier_canonical (b : Int) (largeB : 2 ≤ b) :
    0 < edgeMultiplier b ∧ edgeMultiplier b < edgeModulus b ∧
      0 < edgeModulus b := by
  dsimp [edgeMultiplier, edgeModulus]
  omega

/-- The canonical accepted multiplier forces the raw refinement to inspect
    at least `b - 1` quotient positions in a single step. -/
theorem edge_quotient_count_lower (b : Int) (largeB : 2 ≤ b) :
    (b - 1).toNat ≤
      quotientCount (edgeInterval b) (edgeMultiplier b) (edgeModulus b) b := by
  have modulusPositive := (edge_multiplier_canonical b largeB).2.2
  have lower : ceilDiv
      (2 * b * edgeMultiplier b - (3 * b - 1)) (edgeModulus b) ≤
        2 * b - 1 := by
    apply (ceiling_division _ _ _ modulusPositive).mpr
    dsimp only [edgeMultiplier]
    rw [Int.mul_sub, Int.sub_mul]
    have modulusValue : edgeModulus b = 65536 * b + 1 := rfl
    omega
  have upper : 3 * b - 3 ≤
      ((3 * b - 1) * edgeMultiplier b - 2 * b) / edgeModulus b := by
    apply (Int.le_ediv_iff_mul_le modulusPositive).mpr
    dsimp only [edgeMultiplier]
    simp only [Int.mul_sub, Int.sub_mul, Int.one_mul]
    have modulusValue : edgeModulus b = 65536 * b + 1 := rfl
    omega
  change (b - 1).toNat ≤
    ((((3 * b - 1) * edgeMultiplier b - 2 * b) / edgeModulus b) -
      max 0 (ceilDiv (2 * b * edgeMultiplier b - (3 * b - 1))
        (edgeModulus b)) + 1).toNat
  omega

theorem edge_accepted (b : Int) (largeB : 2 ≤ b) :
    PrefixAccepted ((2 * b) * edgeMultiplier b) (edgeModulus b) b := by
  have decomposition : (2 * b) * edgeMultiplier b =
      (2 * b + 1) + (2 * b - 1) * edgeModulus b := by
    dsimp only [edgeMultiplier]
    rw [Int.mul_sub, Int.sub_mul]
    have modulusValue : edgeModulus b = 65536 * b + 1 := rfl
    omega
  unfold PrefixAccepted
  rw [decomposition, Int.add_mul_emod_self_right,
    Int.emod_eq_of_lt (by omega : 0 ≤ 2 * b + 1)
      (by dsimp [edgeModulus]; omega)]
  omega

/-- Multiples of `32767` in the family have an explicit modular inverse
    witness for their accepted multiplier. -/
theorem edge_unit_witness (turns : Int) (positiveTurns : 0 < turns) :
    (edgeMultiplier (32767 * turns) * (65536 * turns)) %
      edgeModulus (32767 * turns) = 1 := by
  let b := 32767 * turns
  let n := edgeModulus b
  let stride := 65536 * turns
  have modulusPositive : 0 < n := by dsimp [n, b, edgeModulus]; omega
  have key : 32767 * stride = n - 1 := by
    dsimp [stride, n, b, edgeModulus]
    omega
  have decomposition : edgeMultiplier b * stride =
      1 + (stride - 1) * n := by
    change (n - 32767) * stride = 1 + (stride - 1) * n
    rw [Int.sub_mul, Int.sub_mul]
    have commute : n * stride = stride * n := Int.mul_comm n stride
    omega
  rw [decomposition, Int.add_mul_emod_self_right,
    Int.emod_eq_of_lt (by omega : 0 ≤ (1 : Int)) (by omega)]

/-- In one parameterized family, an accepted canonical multiplier with an
    explicit inverse still makes the existing raw loop enumerate at least
    `b - 1` quotient positions. -/
theorem accepted_unit_width_work_family (turns : Int)
    (positiveTurns : 0 < turns) :
    let b := 32767 * turns
    let modulus := edgeModulus b
    let multiplier := edgeMultiplier b
    0 < multiplier ∧ multiplier < modulus ∧
      PrefixAccepted ((2 * b) * multiplier) modulus b ∧
      (multiplier * (65536 * turns)) % modulus = 1 ∧
      (b - 1).toNat ≤
        quotientCount (edgeInterval b) multiplier modulus b := by
  have largeB : 2 ≤ 32767 * turns := by omega
  have canonical := edge_multiplier_canonical (32767 * turns) largeB
  exact ⟨canonical.1, canonical.2.1,
    edge_accepted (32767 * turns) largeB,
    edge_unit_witness turns positiveTurns,
    edge_quotient_count_lower (32767 * turns) largeB⟩

end Cryptopals.PaddingQuotientLower47
