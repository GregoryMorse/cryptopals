import PaddingSourceController

set_option autoImplicit false

namespace Cryptopals.PaddingInitialRotation47

open PaddingIntervals PaddingSourceController PaddingSourceScan

def p : Nat := 340282366920938463463374572247396118727
def q : Nat := 255211775190703847597530920389454065489
def n : Nat := p * q
def b : Int := 2 ^ 240

theorem width_and_exponent :
    2 ^ 255 ≤ n ∧ n < 2 ^ 256 ∧ b = 256 ^ (32 - 2) ∧ p ≠ q ∧
      Nat.Coprime 3 ((p - 1) * (q - 1)) ∧ ceilDiv n (3 * b) = 16384 := by
  decide +kernel

/-- Write s = 16384 j + r. The product modulo n differs from 3br by
    j(16384 · 3b - n) - s(3b - m). Throughout the stated range this error
    is nonnegative and below b. Thus the residue is either below 2b or
    at least 3b. No enumeration of the search interval is needed. -/
theorem misses (m s : Int) (lo : 3 * b - 2 ^ 155 ≤ m) (hi : m < 3 * b)
    (first : 16384 ≤ s) (last : s < 16384 + 2 ^ 31) :
    ¬ PrefixAccepted (m * s) n b := by
  let j := s / 16384
  let r := s % 16384
  have ranging : 1 ≤ j ∧ j ≤ 131072 ∧ 0 ≤ r ∧ r < 16384 ∧
      s = 16384 * j + r := by
    dsimp [j, r]
    omega
  have nonneg : 0 ≤ s := by omega
  have low := Int.mul_le_mul_of_nonneg_right lo nonneg
  have high := Int.mul_le_mul_of_nonneg_right (Int.le_of_lt hi) nonneg
  let residue := m * s - (n : Int) * j
  have bounds : 0 ≤ residue ∧ residue < n ∧
      (residue < 2 * b ∨ 3 * b ≤ residue) := by
    by_cases zero : s = 16384 * j
    · dsimp only [residue, n, p, q, b] at *
      omega
    · have separated : 16384 * j + 1 ≤ s := by omega
      dsimp only [residue, n, p, q, b] at *
      omega
  have eq : m * s % (n : Int) = residue := by
    have form : m * s = residue + (n : Int) * j := by unfold residue; omega
    rw [form, Int.add_mul_emod_self_left, Int.emod_eq_of_lt bounds.1 bounds.2.1]
  unfold PrefixAccepted
  rw [eq]
  omega

theorem initial_scan_absent (m : Int) (oracle : Int → Bool) (fuel : Nat)
    (lo : 3 * b - 2 ^ 155 ≤ m) (hi : m < 3 * b) (budget : fuel ≤ 2 ^ 31)
    (honest : ∀ s, 0 ≤ s → (oracle s = true ↔ PrefixAccepted (m * s) n b)) :
    let result := choose oracle n b (initialState b 1) fuel
    result.answer = none ∧ result.calls = fuel := by
  have start := width_and_exponent.2.2.2.2.2
  let last : Int := 16384 + fuel - 1
  have absent : (scan oracle 16384 last fuel).answer = none := by
    cases h : (scan oracle 16384 last fuel).answer with
    | none => rfl
    | some s =>
      obtain ⟨left, right, hit, _⟩ := found_properties oracle 16384 last s fuel h
      have upper : s < 16384 + 2 ^ 31 := by unfold last at right; omega
      exact False.elim (misses m s lo hi left upper ((honest s (by omega)).mp hit))
  have calls := (absent_properties oracle 16384 last fuel absent).1
  rw [show (last - 16384 + 1).toNat = fuel by unfold last; omega,
    Nat.min_eq_left (Nat.le_refl _)] at calls
  simp only [choose, initialState, start, linear]
  exact ⟨absent, calls⟩

end Cryptopals.PaddingInitialRotation47
