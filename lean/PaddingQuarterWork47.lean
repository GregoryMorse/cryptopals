import PaddingAdaptiveRefine47
import PaddingOracleConcrete47
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.PaddingQuarterWork47

open PaddingIntervals PaddingOracleHistory PaddingRefinementWork47
open PaddingWindowWork47 PaddingAdaptiveRefine47

/-- A modulus congruent to one modulo twelve includes the pinned RSA modulus.
    The selected multiplier is near one quarter of that modulus. -/
def quarterB (t : Int) : Int := 4 * t
def quarterN (v : Int) : Int := 12 * v + 1
def quarterK (v : Int) : Int := 3 * v + 1
def quarterMessage (t : Int) : Int := 12 * t - 4

theorem quarter_parameters (t v : Int) (largeT : 3 ≤ t)
    (vAtLeastT : t ≤ v) :
    let b := quarterB t
    let n := quarterN v
    let k := quarterK v
    let message := quarterMessage t
    0 < b ∧ 3 * b ≤ n ∧ 0 < k ∧ k < n ∧
      2 * b ≤ message ∧ message < 3 * b := by
  dsimp [quarterB, quarterN, quarterK, quarterMessage]
  omega

theorem quarter_accepted (t v : Int) (largeT : 3 ≤ t)
    (vAtLeastT : t ≤ v) :
    PrefixAccepted (quarterMessage t * quarterK v)
      (quarterN v) (quarterB t) := by
  have product : quarterMessage t * quarterK v =
      (3 * t - 1) * quarterN v + (9 * t - 3) := by
    dsimp [quarterMessage, quarterK, quarterN]
    ring
  have nAbove : 9 * t - 3 < quarterN v := by
    dsimp [quarterN]
    omega
  have residue : (quarterMessage t * quarterK v) % quarterN v =
      9 * t - 3 := by
    rw [product]
    simp [Int.emod_eq_of_lt (by omega : 0 ≤ 9 * t - 3) nAbove]
  unfold PrefixAccepted
  rw [residue]
  dsimp [quarterB]
  omega

/-- An explicit inverse establishes that this accepted multiplier is a unit
    for every positive modulus of the stated form. -/
theorem quarter_unit (v : Int) (positiveV : 1 ≤ v) :
    ∃ inverse : Int,
      (quarterK v * inverse) % quarterN v = 1 := by
  refine ⟨-16 * v, ?_⟩
  have bezout : quarterK v * (-16 * v) +
      quarterN v * (4 * v + 1) = 1 := by
    dsimp [quarterK, quarterN]
    ring
  have nLarge : 1 < quarterN v := by
    dsimp [quarterN]
    omega
  have product : quarterK v * (-16 * v) =
      1 - quarterN v * (4 * v + 1) := by omega
  rw [product]
  simp [Int.sub_emod, Int.emod_eq_of_lt (by omega : 0 ≤ (1 : Int)) nLarge]

/-- The ordinary quotient scan performs at least one iteration per four
    integer positions in the initial interval. -/
theorem quarter_raw_count_lower (t v : Int) (largeT : 3 ≤ t)
    (vAtLeastT : t ≤ v) :
    t.toNat ≤ quotientCount
      (PaddingQuotientLower47.edgeInterval (quarterB t))
      (quarterK v) (quarterN v) (quarterB t) := by
  let b := quarterB t
  let n := quarterN v
  let k := quarterK v
  have nPos : 0 < n := by dsimp [n, quarterN]; omega
  have first : ceilDiv (2 * b * k - (3 * b - 1)) n ≤ 2 * t := by
    apply (ceiling_division _ _ _ nPos).mpr
    have identity : 2 * t * n - (2 * b * k - (3 * b - 1)) =
        6 * t - 1 := by
      dsimp [b, n, k, quarterB, quarterN, quarterK]
      ring
    omega
  have last : 3 * t - 1 ≤ ((3 * b - 1) * k - 2 * b) / n := by
    apply (Int.le_ediv_iff_mul_le nPos).mpr
    have identity : ((3 * b - 1) * k - 2 * b) -
        (3 * t - 1) * n = 9 * v + t := by
      dsimp [b, n, k, quarterB, quarterN, quarterK]
      ring
    omega
  change t.toNat ≤
    (((3 * b - 1) * k - 2 * b) / n -
      max 0 (ceilDiv (2 * b * k - (3 * b - 1)) n) + 1).toNat
  omega

theorem quarter_signed_count_lower (t v : Int) (largeT : 3 ≤ t)
    (vAtLeastT : t ≤ v) :
    t.toNat ≤ signedProposalCount
      [PaddingQuotientLower47.edgeInterval (quarterB t)]
      (quarterN v - quarterK v) (quarterN v) (quarterB t) := by
  let b := quarterB t
  let n := quarterN v
  let k := quarterK v
  have nPos : 0 < n := by dsimp [n, quarterN]; omega
  have first : ceilDiv (2 * b * (n - k) - (n - 2 * b)) n ≤
      6 * t := by
    apply (ceiling_division _ _ _ nPos).mpr
    have identity : 6 * t * n -
        (2 * b * (n - k) - (n - 2 * b)) =
        12 * v - 2 * t + 1 := by
      dsimp [b, n, k, quarterB, quarterN, quarterK]
      ring
    omega
  have last : 9 * t - 2 ≤
      ((3 * b - 1) * (n - k) - (n - 3 * b + 1)) / n := by
    apply (Int.le_ediv_iff_mul_le nPos).mpr
    have identity :
        ((3 * b - 1) * (n - k) - (n - 3 * b + 1)) -
          (9 * t - 2) * n = 3 * v + 3 * t := by
      dsimp [b, n, k, quarterB, quarterN, quarterK]
      ring
    omega
  simp only [signedProposalCount, windowProposalCount, Nat.add_zero]
  change t.toNat ≤
    (((3 * b - 1) * (n - k) - (n - 3 * b + 1)) / n -
      max 0 (ceilDiv (2 * b * (n - k) - (n - 2 * b)) n) + 1).toNat
  omega

theorem quarter_adaptive_count_lower (t v : Int) (largeT : 3 ≤ t)
    (vAtLeastT : t ≤ v) :
    t.toNat ≤ adaptiveProposalCount
      [PaddingQuotientLower47.edgeInterval (quarterB t)]
      (quarterK v) (quarterN v) (quarterB t) := by
  have raw := quarter_raw_count_lower t v largeT vAtLeastT
  have signed := quarter_signed_count_lower t v largeT vAtLeastT
  unfold adaptiveProposalCount
  simp only [proposalCount, Nat.add_zero]
  exact Nat.le_min.mpr ⟨raw, signed⟩

def fixtureT : Int := (Cryptopals.SimplePaddingOracle.fixtureB : Int) / 4
def fixtureV : Int :=
  ((Cryptopals.SimplePaddingOracle.fixtureN : Int) - 1) / 12

/-- The pinned distinct-prime RSA fixture lies in the quarter family and
    within its actual fixed-width encoding range. -/
theorem fixture_dimensions :
    3 ≤ fixtureT ∧ fixtureT ≤ fixtureV ∧
      quarterB fixtureT = (Cryptopals.SimplePaddingOracle.fixtureB : Int) ∧
      quarterN fixtureV = (Cryptopals.SimplePaddingOracle.fixtureN : Int) ∧
      (Cryptopals.SimplePaddingOracle.fixtureN : Int) <
        65536 * (Cryptopals.SimplePaddingOracle.fixtureB : Int) := by
  decide +kernel

/-- On the actual two-prime challenge fixture modulus, an admissible padded
    message and an invertible accepted multiplier force at least `B / 4`
    quotient positions even under adaptive signed selection. -/
theorem fixture_accepted_unit_width_work :
    let b := (Cryptopals.SimplePaddingOracle.fixtureB : Int)
    let n := (Cryptopals.SimplePaddingOracle.fixtureN : Int)
    let k := quarterK fixtureV
    let message := quarterMessage fixtureT
    0 < k ∧ k < n ∧ n < 65536 * b ∧
      2 * b ≤ message ∧ message < 3 * b ∧
      PrefixAccepted (message * k) n b ∧
      (∃ inverse : Int, (k * inverse) % n = 1) ∧
      fixtureT.toNat ≤ adaptiveProposalCount
        [PaddingQuotientLower47.edgeInterval b] k n b := by
  rcases fixture_dimensions with ⟨large, vAtLeastT, bEq, nEq, width⟩
  rcases quarter_parameters fixtureT fixtureV large vAtLeastT with
    ⟨_, _, positiveK, belowN, lower, upper⟩
  have accepted := quarter_accepted fixtureT fixtureV large vAtLeastT
  have unit := quarter_unit fixtureV (by omega)
  have work := quarter_adaptive_count_lower fixtureT fixtureV large vAtLeastT
  rw [bEq, nEq] at accepted work
  exact ⟨positiveK, by simpa [nEq] using belowN, width,
    by simpa [bEq] using lower, by simpa [bEq] using upper,
    accepted, by simpa [nEq] using unit, work⟩

theorem fixture_quarter_width : fixtureT.toNat = (2 : Nat) ^ 238 := by
  decide +kernel

theorem fixture_adaptive_count_at_least_pow238 :
    (2 : Nat) ^ 238 ≤ adaptiveProposalCount
      [PaddingQuotientLower47.edgeInterval
        (Cryptopals.SimplePaddingOracle.fixtureB : Int)]
      (quarterK fixtureV)
      (Cryptopals.SimplePaddingOracle.fixtureN : Int)
      (Cryptopals.SimplePaddingOracle.fixtureB : Int) := by
  rcases fixture_accepted_unit_width_work with
    ⟨_, _, _, _, _, _, _, work⟩
  simpa only [fixture_quarter_width] using work

end Cryptopals.PaddingQuarterWork47
