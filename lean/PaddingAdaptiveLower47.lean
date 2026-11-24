import PaddingAdaptiveRefine47
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.PaddingAdaptiveLower47

open PaddingIntervals PaddingOracleHistory PaddingRefinementWork47
open PaddingWindowWork47 PaddingAdaptiveRefine47

def familyB (turns : Int) : Int := 9 * turns + 5
def familyN (turns : Int) : Int := 589824 * turns + 327681
def familyK (turns : Int) : Int := 196608 * turns + 109228
def familyMessage (turns : Int) : Int := 27 * turns + 12

theorem family_parameters (turns : Int) (nonnegative : 0 ≤ turns) :
    let b := familyB turns
    let n := familyN turns
    let k := familyK turns
    let message := familyMessage turns
    0 < b ∧ 3 * b ≤ n ∧ 0 < k ∧ k < n ∧
      2 * b ≤ message ∧ message ≤ 3 * b - 1 ∧
      n = 65536 * b + 1 ∧ 3 * (k - 1) = n := by
  dsimp [familyB, familyN, familyK, familyMessage]
  omega

theorem family_product (turns : Int) :
    familyMessage turns * familyK turns =
      (9 * turns + 4) * familyN turns + familyMessage turns := by
  dsimp [familyMessage, familyK, familyN]
  ring

theorem family_accepted (turns : Int) (nonnegative : 0 ≤ turns) :
    PrefixAccepted (familyMessage turns * familyK turns)
      (familyN turns) (familyB turns) := by
  have parameters := family_parameters turns nonnegative
  have lower := parameters.2.2.2.2.1
  have upper := parameters.2.2.2.2.2.1
  have nPos := parameters.2.2.1
  have messageNonnegative : 0 ≤ familyMessage turns := by
    dsimp [familyMessage]
    omega
  have messageBelow : familyMessage turns < familyN turns := by
    dsimp [familyMessage, familyN]
    omega
  have residue : (familyMessage turns * familyK turns) % familyN turns =
      familyMessage turns := by
    rw [family_product]
    simp [Int.emod_eq_of_lt messageNonnegative messageBelow]
  unfold PrefixAccepted
  rw [residue]
  exact ⟨lower, by omega⟩

/-- The costly accepted multiplier is a unit: the displayed inverse is an
    explicit integer Bézout witness, not a primality assumption. -/
theorem family_unit_witness (turns : Int) (nonnegative : 0 ≤ turns) :
    ∃ inverse : Int,
      (familyK turns * inverse) % familyN turns = 1 := by
  let q : Int := 65536 * turns + 36409
  refine ⟨1 - 3 * q, ?_⟩
  have bezout : familyK turns * (1 - 3 * q) +
      familyN turns * q = 1 := by
    dsimp [q, familyK, familyN]
    ring
  have nLarge : 1 < familyN turns := by
    dsimp [familyN]
    omega
  have product : familyK turns * (1 - 3 * q) =
      1 - familyN turns * q := by omega
  rw [product]
  simp [Int.sub_emod, Int.emod_eq_of_lt (by omega : 0 ≤ (1 : Int)) nLarge]

theorem family_raw_count_lower (turns : Int) (nonnegative : 0 ≤ turns) :
    (3 * turns + 1).toNat ≤
      quotientCount (PaddingQuotientLower47.edgeInterval (familyB turns))
        (familyK turns) (familyN turns) (familyB turns) := by
  let b := familyB turns
  let n := familyN turns
  let k := familyK turns
  have nPos : 0 < n := by dsimp [n, familyN]; omega
  have first : ceilDiv (2 * b * k - (3 * b - 1)) n ≤ 6 * turns + 4 := by
    apply (ceiling_division _ _ _ nPos).mpr
    have identity : (6 * turns + 4) * n -
        (2 * b * k - (3 * b - 1)) =
        2 * (196608 * turns + 109227) + (b - 1) := by
      dsimp [b, n, k, familyB, familyN, familyK]
      ring
    have rhsNonnegative :
        0 ≤ 2 * (196608 * turns + 109227) + (b - 1) := by
      dsimp [b, familyB]
      omega
    omega
  have last : 9 * turns + 4 ≤
      ((3 * b - 1) * k - 2 * b) / n := by
    apply (Int.le_ediv_iff_mul_le nPos).mpr
    have identity : ((3 * b - 1) * k - 2 * b) -
        (9 * turns + 4) * n =
        2 * (196608 * turns + 109227) + (b - 1) := by
      dsimp [b, n, k, familyB, familyN, familyK]
      ring
    have rhsNonnegative :
        0 ≤ 2 * (196608 * turns + 109227) + (b - 1) := by
      dsimp [b, familyB]
      omega
    omega
  change (3 * turns + 1).toNat ≤
    (((3 * b - 1) * k - 2 * b) / n -
      max 0 (ceilDiv (2 * b * k - (3 * b - 1)) n) + 1).toNat
  omega

theorem family_signed_count_lower (turns : Int) (nonnegative : 0 ≤ turns) :
    (3 * turns + 1).toNat ≤
      signedProposalCount [PaddingQuotientLower47.edgeInterval (familyB turns)]
        (familyN turns - familyK turns) (familyN turns) (familyB turns) := by
  let b := familyB turns
  let n := familyN turns
  let k := familyK turns
  have nPos : 0 < n := by dsimp [n, familyN]; omega
  have first : ceilDiv (2 * b * (n - k) - (n - 2 * b)) n ≤
      12 * turns + 6 := by
    apply (ceiling_division _ _ _ nPos).mpr
    have identity : (12 * turns + 6) * n -
        (2 * b * (n - k) - (n - 2 * b)) =
        196608 * turns + 109227 := by
      dsimp [b, n, k, familyB, familyN, familyK]
      ring
    omega
  have last : 18 * turns + 8 ≤
      ((3 * b - 1) * (n - k) - (n - 3 * b + 1)) / n := by
    apply (Int.le_ediv_iff_mul_le nPos).mpr
    have identity :
        ((3 * b - 1) * (n - k) - (n - 3 * b + 1)) -
          (18 * turns + 8) * n =
        196608 * turns + 109227 := by
      dsimp [b, n, k, familyB, familyN, familyK]
      ring
    omega
  simp only [signedProposalCount, windowProposalCount, Nat.add_zero]
  change (3 * turns + 1).toNat ≤
    (((3 * b - 1) * (n - k) - (n - 3 * b + 1)) / n -
      max 0 (ceilDiv (2 * b * (n - k) - (n - 2 * b)) n) + 1).toNat
  omega

theorem family_adaptive_count_lower (turns : Int) (nonnegative : 0 ≤ turns) :
    (3 * turns + 1).toNat ≤
      adaptiveProposalCount
        [PaddingQuotientLower47.edgeInterval (familyB turns)]
        (familyK turns) (familyN turns) (familyB turns) := by
  have raw := family_raw_count_lower turns nonnegative
  have signed := family_signed_count_lower turns nonnegative
  unfold adaptiveProposalCount
  simp only [proposalCount, Nat.add_zero]
  exact Nat.le_min.mpr ⟨raw, signed⟩

/-- Even the cheaper of the two exact quotient scans has width-proportional
    work on an unbounded family of accepted, invertible multipliers. -/
theorem accepted_unit_adaptive_width_work_family (turns : Int)
    (nonnegative : 0 ≤ turns) :
    let b := familyB turns
    let n := familyN turns
    let k := familyK turns
    let message := familyMessage turns
    0 < k ∧ k < n ∧
      2 * b ≤ message ∧ message ≤ 3 * b - 1 ∧
      PrefixAccepted (message * k) n b ∧
      (∃ inverse : Int, (k * inverse) % n = 1) ∧
      (3 * turns + 1).toNat ≤
        adaptiveProposalCount [PaddingQuotientLower47.edgeInterval b]
          k n b := by
  rcases family_parameters turns nonnegative with
    ⟨_, _, positiveK, belowN, lower, upper, _, _⟩
  exact ⟨positiveK, belowN, lower, upper,
    family_accepted turns nonnegative,
    family_unit_witness turns nonnegative,
    family_adaptive_count_lower turns nonnegative⟩

end Cryptopals.PaddingAdaptiveLower47
