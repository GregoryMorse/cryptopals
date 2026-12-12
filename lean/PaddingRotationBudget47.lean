import PaddingInitialRotation47
import PaddingRotationPrimes47
import PaddingPublicEarlyController47
import ThreeUnitGap
import Mathlib.Data.Fintype.Pi
import Mathlib.Data.Fintype.Prod

set_option autoImplicit false

namespace Cryptopals.PaddingInitialRotation47

open PaddingIntervals PaddingSourceController
open PaddingPublicEarlyController47 PaddingPublicIntervalReadout47

/-- The first entry check succeeds. For every remaining budget through
    2^31, the actual early public controller exhausts without a refinement. -/
theorem initial_run_exhausts (m : Int) (oracle : Int → Bool) (ciphertext fuel : Nat)
    (lo : 3 * b - 2 ^ 155 ≤ m) (hi : m < 3 * b) (budget : fuel ≤ 2 ^ 31)
    (honest : ∀ s, 0 ≤ s → (oracle s = true ↔ PrefixAccepted (m * s) n b)) :
    let result := runPublic oracle n 3 ciphertext b (initialState b 1) fuel
    oracle 1 = true ∧ result.answer = none ∧ result.calls = fuel ∧
      result.state = initialState b 1 := by
  have entry : oracle 1 = true := by
    apply (honest 1 (by decide)).mpr
    have range : 0 ≤ m ∧ m < n ∧ 2 * b ≤ m := by
      dsimp only [b, n, p, q] at *
      omega
    unfold PrefixAccepted
    rw [Int.mul_one, Int.emod_eq_of_lt range.1 range.2.1]
    exact ⟨range.2.2, hi⟩
  have read : readout (initialState b 1).intervals = none := by decide +kernel
  have many : ¬intervalTotal (initialState b 1).intervals ≤ 3 := by decide +kernel
  obtain ⟨absent, count⟩ := initial_scan_absent m oracle fuel lo hi budget honest
  refine ⟨entry, ?_⟩
  cases fuel with
  | zero => simp [runPublic.eq_def, read, many]
  | succ k =>
    rw [runPublic.eq_def, read]
    simp only [many, ↓reduceIte, absent]
    exact ⟨trivial, count, trivial⟩

/-- Every digit is a nonzero byte. The least significant digit has index 0. -/
abbrev Bytes (k : Nat) := Fin k → Fin 255

def digits : (k : Nat) → Bytes k → Nat
  | 0, _ => 0
  | k + 1, w => (w 0).val + 1 + 256 * digits k (fun i => w i.succ)

theorem digits_lt (k : Nat) (w : Bytes k) : digits k w < 256 ^ k := by
  induction k with
  | zero => simp [digits]
  | succ k ih =>
    have recBound := ih (fun i => w i.succ)
    have byte := (w 0).isLt
    rw [digits, pow_succ]
    omega

/-- The 28 independent padding bytes are grouped into 11 high bytes,
    16 middle bytes and one low byte. The full 32-byte encoding is
    00 02 || padding || 00 || payload, for any fixed one-byte payload. -/
abbrev Sample := Bytes 11 × Bytes 16 × Fin 255

def block (payload : Fin 256) (w : Sample) : Nat :=
  (2 * 256 ^ 11 + digits 11 w.1) * 256 ^ 19 +
    digits 16 w.2.1 * 256 ^ 3 + (w.2.2.val + 1) * 256 ^ 2 + payload.val

def highBytes : Bytes 11 := fun _ => 254

theorem high_bytes_in_range (payload : Fin 256) (mid : Bytes 16) (low : Fin 255) :
    let m : Int := block payload (highBytes, mid, low)
    3 * b - 2 ^ 155 ≤ m ∧ m < 3 * b := by
  have high : digits 11 highBytes = 256 ^ 11 - 1 := by decide +kernel
  have below := digits_lt 16 mid
  have lowByte := low.isLt
  have last := payload.isLt
  dsimp only [block, b]
  rw [high]
  omega

/-- For each middle string at least one of the three low bytes 1, 2, 3
    gives a unit. Thus these inputs really take the interval branch. -/
theorem unit_low_byte (payload : Fin 256) (mid : Bytes 16) :
    ∃ low : Fin 255, Nat.Coprime (block payload (highBytes, mid, low)) n := by
  let start := block payload (highBytes, mid, 0)
  have unit := ThreeUnitGap.three_spaced_have_unit p q start 65536 (by decide)
    PaddingRotationPrimes47.primeP PaddingRotationPrimes47.primeQ
    (by decide) (by decide)
  rcases unit with a | b' | c
  · exact ⟨0, a⟩
  · refine ⟨1, ?_⟩
    rw [show block payload (highBytes, mid, 1) = start + 65536 by
      dsimp only [block, start]
      change _ + (1 + 1) * 256 ^ 2 + _ = _ + (0 + 1) * 256 ^ 2 + _ + 65536
      omega]
    exact b'
  · refine ⟨2, ?_⟩
    rw [show block payload (highBytes, mid, 2) = start + 2 * 65536 by
      dsimp only [block, start]
      change _ + (2 + 1) * 256 ^ 2 + _ = _ + (0 + 1) * 256 ^ 2 + _ + 2 * 65536
      omega]
    exact c

def observed (m : Nat) (s : Int) : Bool :=
  decide (2 * b ≤ (m * s) % (n : Int) ∧ (m * s) % (n : Int) < 3 * b)

/-- Include all entry checks in the counted event. The query at one has
    already been charged when the controller starts. -/
def entryThenMissing (m fuel : Nat) : Prop :=
  let c := m ^ 3 % n
  0 < c ∧ c < n ∧ Nat.Coprime c n ∧ observed m 1 = true ∧
    (runPublic (observed m) n 3 c b (initialState b 1) fuel).answer = none

theorem entry_then_missing (m fuel : Nat) (budget : fuel ≤ 2 ^ 31)
    (unit : Nat.Coprime m n)
    (range : 3 * b - 2 ^ 155 ≤ (m : Int) ∧ (m : Int) < 3 * b) :
    entryThenMissing m fuel := by
  have coprime : Nat.Coprime (m ^ 3 % n) n := by
    change Nat.gcd (m ^ 3 % n) n = 1
    rw [← Nat.gcd_rec n (m ^ 3), Nat.gcd_comm]
    exact unit.pow_left 3
  have nonzero : 0 < m ^ 3 % n := by
    by_contra! h
    have eq := Nat.eq_zero_of_le_zero h
    rw [eq, Nat.coprime_zero_left] at coprime
    exact (by decide : n ≠ 1) coprime
  have honest : ∀ s, 0 ≤ s → (observed m s = true ↔ PrefixAccepted (m * s) n b) := by
    intro s _
    simp only [observed, decide_eq_true_eq, PrefixAccepted]
  have run := initial_run_exhausts m (observed m) (m ^ 3 % n) fuel
    range.1 range.2 budget honest
  exact ⟨nonzero, Nat.mod_lt _ (by decide), coprime, run.1, run.2.1⟩

/-- Count the event in the entire uniform padding space. -/
noncomputable def missing (payload : Fin 256) (fuel : Nat) : Finset Sample := by
  classical
  exact Finset.univ.filter fun w => entryThenMissing (block payload w) fuel

private theorem count_injection {A B : Type} [Fintype A] [Fintype B]
    (event : B → Prop) [DecidablePred event] (f : A → B)
    (inj : Function.Injective f) (hits : ∀ a, event (f a)) :
    Fintype.card A ≤ (Finset.univ.filter event).card := by
  classical
  have inc : Finset.univ.image f ⊆ Finset.univ.filter event := by
    refine Finset.image_subset_iff.mpr fun a _ => ?_
    exact Finset.mem_filter.mpr ⟨Finset.mem_univ _, hits a⟩
  simpa only [Finset.card_image_of_injective _ inj, Finset.card_univ]
    using Finset.card_le_card inc

theorem missing_card_lower (payload : Fin 256) (fuel : Nat) (budget : fuel ≤ 2 ^ 31) :
    255 ^ 16 ≤ (missing payload fuel).card := by
  classical
  let selected := fun mid => Classical.choose (unit_low_byte payload mid)
  let embed : Bytes 16 → Sample := fun mid => (highBytes, mid, selected mid)
  have inj : Function.Injective embed := by
    intro x y eq
    exact congrArg (fun w : Sample => w.2.1) eq
  have hits (mid : Bytes 16) : entryThenMissing (block payload (embed mid)) fuel := by
    let m := block payload (embed mid)
    have unit : Nat.Coprime m n := Classical.choose_spec (unit_low_byte payload mid)
    have range := high_bytes_in_range payload mid (selected mid)
    exact entry_then_missing m fuel budget unit range
  have count : Fintype.card (Bytes 16) ≤ (missing payload fuel).card :=
    count_injection (fun w => entryThenMissing (block payload w) fuel) embed inj hits
  simpa only [Bytes, Fintype.card_fun, Fintype.card_fin] using count

/-- On this admitted modulus every fixed one-byte payload has failure
    probability greater than 2^-96 for independent uniform nonzero padding.
    This is an exact count for a lower bound, with no sampling hypothesis
    about the replies to successive queries. -/
theorem padding_budget_obstruction (payload : Fin 256) (fuel : Nat)
    (budget : fuel ≤ 2 ^ 31) :
    Fintype.card Sample < (missing payload fuel).card * 2 ^ 96 ∧
      ¬ (missing payload fuel).card * 2 ^ 128 ≤ Fintype.card Sample := by
  have count := missing_card_lower payload fuel budget
  simp only [Sample, Bytes, Fintype.card_prod, Fintype.card_fun, Fintype.card_fin]
  omega

end Cryptopals.PaddingInitialRotation47
