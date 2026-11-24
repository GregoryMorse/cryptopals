import TwistReadoutComposition60
import Mathlib.Data.Fintype.BigOperators
import Mathlib.Algebra.BigOperators.Ring.Finset

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistFiniteReadoutEvent60
open TwistReadoutScan60 TwistReadoutComposition60

variable {Ω G Tag : Type} [Fintype Ω] [DecidableEq Ω]
  [AddCommGroup G] [DecidableEq Tag]

def guessTag (base : Nat → G) (tag : Ω → Nat → G → Tag) :
    Ω → Nat → Nat → Tag :=
  fun sample order guess => tag sample order (guess • base order)

def wrongGuesses (secret order : Nat) : Finset Nat :=
  (Finset.range (halfBudget order)).erase
    (TwistUnsignedOracle.unsignedResidue order secret)

def collision (base : Nat → G) (tag : Ω → Nat → G → Tag)
    (observed : Ω → Nat → Tag) (order guess : Nat) : Finset Ω :=
  Finset.univ.filter fun sample =>
    guessTag base tag sample order guess = observed sample order

def scanBad (base : Nat → G) (tag : Ω → Nat → G → Tag)
    (observed : Ω → Nat → Tag) (secret : Nat) : Finset Ω :=
  TwistSignedCRT.factors.toFinset.biUnion fun order =>
    (wrongGuesses secret order).biUnion fun guess =>
      collision base tag observed order guess

theorem wrong_count (secret order : Nat) (positive : 0 < order) :
    (wrongGuesses secret order).card = order / 2 := by
  have within := TwistUnsignedOracle.unsigned_within_half order secret positive
  rw [wrongGuesses, halfBudget,
    Finset.card_erase_of_mem (Finset.mem_range.mpr within), Finset.card_range]
  exact Nat.add_sub_cancel _ _

theorem exact_wrong_comparisons :
    (∑ order ∈ TwistSignedCRT.factors.toFinset, order / 2) = 1417906 := by
  decide +kernel

theorem no_false_match (base : Nat → G) (tag : Ω → Nat → G → Tag)
    (observed : Ω → Nat → Tag) (secret : Nat) (sample : Ω)
    (safe : sample ∉ scanBad base tag observed secret) :
    ∀ order ∈ TwistSignedCRT.factors,
      ∀ guess < halfBudget order,
        guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
          guessTag base tag sample order guess ≠ observed sample order := by
  intro order member guess within wrong matched
  apply safe
  exact Finset.mem_biUnion.mpr ⟨order, List.mem_toFinset.mpr member,
    Finset.mem_biUnion.mpr ⟨guess,
      by simp [wrongGuesses, within, wrong],
      by simp [collision, matched]⟩⟩

/-- A single per-pair 256-bit law suffices; all wrong comparisons may be
    arbitrarily correlated. -/
theorem scan_bad_count (base : Nat → G) (tag : Ω → Nat → G → Tag)
    (observed : Ω → Nat → Tag) (secret : Nat)
    (pairLaw : ∀ order ∈ TwistSignedCRT.factors,
      ∀ guess < halfBudget order,
        guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
          (collision base tag observed order guess).card * 2 ^ 256 ≤
            2 * Fintype.card Ω) :
    (scanBad base tag observed secret).card * 2 ^ 256 ≤
      2835812 * Fintype.card Ω := by
  have bound : (scanBad base tag observed secret).card ≤
      ∑ order ∈ TwistSignedCRT.factors.toFinset,
        ∑ guess ∈ wrongGuesses secret order,
          (collision base tag observed order guess).card := by
    apply Finset.card_biUnion_le.trans
    apply Finset.sum_le_sum
    intro order member
    exact Finset.card_biUnion_le
  calc
    _ ≤ (∑ order ∈ TwistSignedCRT.factors.toFinset,
        ∑ guess ∈ wrongGuesses secret order,
          (collision base tag observed order guess).card) * 2 ^ 256 :=
      Nat.mul_le_mul_right _ bound
    _ = ∑ order ∈ TwistSignedCRT.factors.toFinset,
        ∑ guess ∈ wrongGuesses secret order,
          (collision base tag observed order guess).card * 2 ^ 256 := by
      simp [Finset.sum_mul]
    _ ≤ ∑ order ∈ TwistSignedCRT.factors.toFinset,
        ∑ _guess ∈ wrongGuesses secret order, 2 * Fintype.card Ω := by
      apply Finset.sum_le_sum
      intro order member
      apply Finset.sum_le_sum
      intro guess present
      have properties : guess ≠ TwistUnsignedOracle.unsignedResidue order secret ∧
          guess < halfBudget order := by
        simpa [wrongGuesses] using present
      exact pairLaw order (List.mem_toFinset.mp member) guess
        properties.2 properties.1
    _ = ∑ order ∈ TwistSignedCRT.factors.toFinset,
        (order / 2) * (2 * Fintype.card Ω) := by
      apply Finset.sum_congr rfl
      intro order member
      rw [Finset.sum_const, smul_eq_mul,
        wrong_count secret order
          (Nat.pos_of_ne_zero
            (TwistSignedCRT.factors_nonzero order
              (List.mem_toFinset.mp member)))]
    _ = 2835812 * Fintype.card Ω := by
      rw [← Finset.sum_mul, exact_wrong_comparisons]
      omega

/-- On every source outside the counted scan event, the seven-factor scan
    returns the exact unsigned records, retains the correct signed class and
    obeys its finite scan and branch budgets. -/
theorem readout_outside_scan_bad
    (base : Nat → G) (tag : Ω → Nat → G → Tag)
    (observed : Ω → Nat → Tag) (secret : Nat) (sample : Ω)
    (exactOrder : ∀ order ∈ TwistSignedCRT.factors,
      addOrderOf (base order) = order)
    (tagNeg : ∀ order ∈ TwistSignedCRT.factors,
      ∀ point, tag sample order (-point) = tag sample order point)
    (honest : ∀ order ∈ TwistSignedCRT.factors,
      observed sample order = tag sample order (secret • base order))
    (safe : sample ∉ scanBad base tag observed secret) :
    (collect (guessTag base tag sample) (observed sample)
      TwistSignedCRT.factors).1 =
        some (unsignedRecords secret TwistSignedCRT.factors) ∧
      secret % 37220200115549684379403037 ∈
        SignedCrtRepresentatives.rawRepresentatives
          (unsignedRecords secret TwistSignedCRT.factors) ∧
      (SignedCrtRepresentatives.rawRepresentatives
        (unsignedRecords secret TwistSignedCRT.factors)).length ≤ 128 ∧
      (collect (guessTag base tag sample) (observed sample)
        TwistSignedCRT.factors).2 ≤ 1417913 := by
  exact seven_factor_signed_class_complete base (tag sample)
    (observed sample) secret exactOrder tagNeg honest
    (no_false_match base tag observed secret sample safe)

/-- Reserve two more 256-bit comparison terms for a separate parity event.
    Its internal law is supplied explicitly; no independence is needed. -/
theorem scan_and_parity_count_128
    (base : Nat → G) (tag : Ω → Nat → G → Tag)
    (observed : Ω → Nat → Tag) (secret : Nat) (parityBad : Finset Ω)
    (scanBound : (scanBad base tag observed secret).card * 2 ^ 256 ≤
      2835812 * Fintype.card Ω)
    (parityBound : parityBad.card * 2 ^ 256 ≤
      2 * Fintype.card Ω) :
    ((scanBad base tag observed secret) ∪ parityBad).card * 2 ^ 128 ≤
      Fintype.card Ω := by
  have unionCard := Finset.card_union_le
    (scanBad base tag observed secret) parityBad
  have allocated :
      ((scanBad base tag observed secret) ∪ parityBad).card * 2 ^ 256 ≤
        2835814 * Fintype.card Ω := by
    calc
      _ ≤ ((scanBad base tag observed secret).card + parityBad.card) *
          2 ^ 256 := Nat.mul_le_mul_right _ unionCard
      _ = (scanBad base tag observed secret).card * 2 ^ 256 +
          parityBad.card * 2 ^ 256 := by rw [Nat.add_mul]
      _ ≤ 2835812 * Fintype.card Ω +
          2 * Fintype.card Ω := Nat.add_le_add scanBound parityBound
      _ = 2835814 * Fintype.card Ω := by omega
  have numeric : 2835814 ≤ (2 : Nat) ^ 128 := by decide +kernel
  have upper := allocated.trans
    (Nat.mul_le_mul_right (Fintype.card Ω) numeric)
  have powers : (2 : Nat) ^ 256 = 2 ^ 128 * 2 ^ 128 := by decide +kernel
  rw [powers, ← Nat.mul_assoc,
    Nat.mul_comm (2 ^ 128) (Fintype.card Ω)] at upper
  exact Nat.le_of_mul_le_mul_right upper (by decide +kernel)

/-- The seven-factor finite readout and the complete two-event allocation
    share one source space. A downstream parity/finish theorem may use the
    same bad set without treating the two events as independent. -/
theorem seven_factor_joint_readout_128
    (base : Nat → G) (tag : Ω → Nat → G → Tag)
    (observed : Ω → Nat → Tag) (secret : Nat) (parityBad : Finset Ω)
    (exactOrder : ∀ order ∈ TwistSignedCRT.factors,
      addOrderOf (base order) = order)
    (tagNeg : ∀ sample, ∀ order ∈ TwistSignedCRT.factors,
      ∀ point, tag sample order (-point) = tag sample order point)
    (honest : ∀ sample, ∀ order ∈ TwistSignedCRT.factors,
      observed sample order = tag sample order (secret • base order))
    (pairLaw : ∀ order ∈ TwistSignedCRT.factors,
      ∀ guess < halfBudget order,
        guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
          (collision base tag observed order guess).card * 2 ^ 256 ≤
            2 * Fintype.card Ω)
    (parityBound : parityBad.card * 2 ^ 256 ≤
      2 * Fintype.card Ω) :
    ((scanBad base tag observed secret) ∪ parityBad).card * 2 ^ 128 ≤
        Fintype.card Ω ∧
      ∀ sample ∉ (scanBad base tag observed secret) ∪ parityBad,
        (collect (guessTag base tag sample) (observed sample)
          TwistSignedCRT.factors).1 =
            some (unsignedRecords secret TwistSignedCRT.factors) ∧
        secret % 37220200115549684379403037 ∈
          SignedCrtRepresentatives.rawRepresentatives
            (unsignedRecords secret TwistSignedCRT.factors) ∧
        (SignedCrtRepresentatives.rawRepresentatives
          (unsignedRecords secret TwistSignedCRT.factors)).length ≤ 128 ∧
        (collect (guessTag base tag sample) (observed sample)
          TwistSignedCRT.factors).2 ≤ 1417913 := by
  have count := scan_and_parity_count_128 base tag observed secret parityBad
    (scan_bad_count base tag observed secret pairLaw) parityBound
  refine ⟨count, ?_⟩
  intro sample safe
  have scanSafe : sample ∉ scanBad base tag observed secret := by
    intro present
    exact safe (Finset.mem_union_left _ present)
  exact readout_outside_scan_bad base tag observed secret sample
    exactOrder (tagNeg sample) (honest sample) scanSafe

end Cryptopals.TwistFiniteReadoutEvent60
