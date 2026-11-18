import TrialPrimePowers

set_option autoImplicit false

/-! Factor a positive integer up to a supplied divisor limit. The trial sequence
visits two and the subsequent odd candidates and stops at the square guard. -/
namespace Cryptopals.BoundedTrialPrimePowers

open TrialPrimePowers

def successor (candidate : Nat) : Nat := if candidate = 2 then 3 else candidate + 2

private theorem successor_gt (candidate : Nat) : candidate < successor candidate := by
  unfold successor
  split <;> omega

private theorem successor_odd (candidate : Nat) (two : 2 ≤ candidate)
    (trial : candidate = 2 ∨ candidate % 2 = 1) : successor candidate % 2 = 1 := by
  unfold successor
  split <;> omega

private theorem prime_before_successor {candidate prime : Nat} (two : 2 ≤ candidate)
    (trial : candidate = 2 ∨ candidate % 2 = 1) (primeProof : prime.Prime)
    (before : prime < successor candidate) : prime ≤ candidate := by
  have parity := primeProof.eq_two_or_odd
  unfold successor at before
  split at before <;> omega

structure Result where
  factors : List (Nat × Nat)
  cofactor : Nat
  tested : Nat

def product : List (Nat × Nat) → Nat
  | [] => 1
  | (prime, exponent) :: rest => prime ^ exponent * product rest

def finish (limit value : Nat) : Result :=
  if 1 < value ∧ value ≤ limit then ⟨[(value, 1)], 1, 0⟩ else ⟨[], value, 0⟩

def scan (limit candidate : Nat) (two : 2 ≤ candidate) (value : Nat) : Result :=
  if _active : candidate ≤ limit ∧ candidate * candidate ≤ value then
    let part := remove candidate two value
    let tail := scan limit (successor candidate) (by have := successor_gt candidate; omega) part.cofactor
    let factors := if part.exponent = 0 then tail.factors else (candidate, part.exponent) :: tail.factors
    ⟨factors, tail.cofactor, tail.tested + 1⟩
  else finish limit value
  termination_by limit + 1 - candidate
  decreasing_by have rise := successor_gt candidate; omega

def factor (limit value : Nat) : Result := scan limit 2 (by decide) value

private def NoSmaller (candidate value : Nat) : Prop :=
  ∀ prime, prime.Prime → prime < candidate → ¬prime ∣ value

structure Correct (limit candidate value : Nat) (result : Result) : Prop where
  positive : 0 < result.cofactor
  reconstruct : product result.factors * result.cofactor = value
  entries : ∀ (prime exponent : Nat), (prime, exponent) ∈ result.factors →
    prime.Prime ∧ candidate ≤ prime ∧ prime ≤ limit ∧ 0 < exponent ∧ exponent = value.factorization prime
  ordered : result.factors.Pairwise fun left right => left.1 < right.1
  cofactor_clear : ∀ prime, prime.Prime → prime ≤ limit → ¬prime ∣ result.cofactor
  work : result.tested ≤ limit + 1 - candidate

private theorem terminal_prime {candidate value : Nat} (nonunit : 1 < value)
    (noSmaller : NoSmaller candidate value) (stop : ¬candidate * candidate ≤ value) : value.Prime := by
  by_contra composite
  have leastPrime := Nat.minFac_prime (by omega : value ≠ 1)
  have leastBound := Nat.minFac_sq_le_self (by omega : 0 < value) composite
  have before : value.minFac < candidate := by nlinarith
  exact noSmaller _ leastPrime before (Nat.minFac_dvd value)

private theorem finish_correct {limit candidate value : Nat} (positive : 0 < value)
    (noSmaller : NoSmaller candidate value) (stopped : ¬(candidate ≤ limit ∧ candidate * candidate ≤ value)) :
    Correct limit candidate value (finish limit value) := by
  unfold finish
  split
  · rename_i includeFinal
    have candidateFits : candidate ≤ limit := by
      by_contra past
      have leastPrime := Nat.minFac_prime (by have := includeFinal.1; omega : value ≠ 1)
      have leastBound := Nat.minFac_le positive
      exact noSmaller _ leastPrime (by have := includeFinal.2; omega) (Nat.minFac_dvd value)
    have primeProof := terminal_prime includeFinal.1 noSmaller (fun square => stopped ⟨candidateFits, square⟩)
    have after : candidate ≤ value := Nat.le_of_not_gt (fun before => noSmaller _ primeProof before (dvd_rfl))
    refine ⟨Nat.zero_lt_one, by simp [product], ?_, by simp, ?_, Nat.zero_le _⟩
    · intro prime exponent member
      have same := List.mem_singleton.mp member
      cases same
      exact ⟨primeProof, after, includeFinal.2, by decide, primeProof.factorization_self.symm⟩
    · intro prime pp _ divides
      have := Nat.le_of_dvd (by decide : 0 < 1) divides
      have := pp.two_le
      omega
  · rename_i excluded
    refine ⟨positive, by simp [product], by simp, by simp, ?_, Nat.zero_le _⟩
    intro prime pp bounded divides
    have after : candidate ≤ prime := Nat.le_of_not_gt (fun before => noSmaller _ pp before divides)
    have candidateFits := after.trans bounded
    have nonunit := pp.one_lt.trans_le (Nat.le_of_dvd positive divides)
    have valuePrime := terminal_prime nonunit noSmaller (fun square => stopped ⟨candidateFits, square⟩)
    have same := (Nat.prime_dvd_prime_iff_eq pp valuePrime).mp divides
    exact excluded ⟨nonunit, same ▸ bounded⟩

private theorem trial_prime {candidate value : Nat} (two : 2 ≤ candidate) (positive : 0 < value)
    (noSmaller : NoSmaller candidate value) (divides : candidate ∣ value) : candidate.Prime := by
  let state : TrialPrimeDivisors63.State value := {
    remaining := value, positive := positive, divisor := candidate, two := two, found := [],
    primes := by simp, coverage := by simp, noSmall := noSmaller }
  exact TrialPrimeDivisors63.trial_is_prime state divides

theorem scan_correct (limit candidate : Nat) (two : 2 ≤ candidate) (value : Nat)
    (trial : candidate = 2 ∨ candidate % 2 = 1) (positive : 0 < value)
    (noSmaller : NoSmaller candidate value) : Correct limit candidate value (scan limit candidate two value) := by
  rw [scan]
  split
  · rename_i active
    let part := remove candidate two value
    have rise := successor_gt candidate
    have nextTwo : 2 ≤ successor candidate := two.trans rise.le
    have remainsPositive : 0 < part.cofactor := remove_positive candidate two value positive
    have reconstruct : value = candidate ^ part.exponent * part.cofactor := remove_reconstruct candidate two value
    have noSmallerNext : NoSmaller (successor candidate) part.cofactor := by
      intro prime pp before divides
      have through := prime_before_successor two trial pp before
      by_cases same : prime = candidate
      · subst prime
        exact remove_not_divisible candidate two value positive divides
      · have divisorOfValue : part.cofactor ∣ value :=
          ⟨candidate ^ part.exponent, reconstruct.trans (Nat.mul_comm _ _)⟩
        exact noSmaller prime pp (lt_of_le_of_ne through same) (divides.trans divisorOfValue)
    let tail := scan limit (successor candidate) nextTwo part.cofactor
    have ih : Correct limit (successor candidate) part.cofactor tail :=
      scan_correct limit (successor candidate) nextTwo part.cofactor
        (Or.inr (successor_odd candidate two trial)) remainsPositive noSmallerNext
    have work : tail.tested + 1 ≤ limit + 1 - candidate := by
      have tailWork := ih.work
      have fits := active.1
      omega
    change Correct limit candidate value
      ⟨if part.exponent = 0 then tail.factors else (candidate, part.exponent) :: tail.factors, tail.cofactor, tail.tested + 1⟩
    split
    · rename_i zero
      have unchanged : part.cofactor = value := by simpa only [zero, pow_zero, one_mul] using reconstruct.symm
      refine ⟨ih.positive, ih.reconstruct.trans unchanged, ?_, ih.ordered, ih.cofactor_clear, work⟩
      intro prime exponent member
      obtain ⟨pp, after, bounded, nonzero, exactExponent⟩ := ih.entries prime exponent member
      exact ⟨pp, rise.le.trans after, bounded, nonzero, exactExponent.trans (congrArg (fun n => n.factorization prime) unchanged)⟩
    · rename_i nonzero
      have factorPositive : 0 < part.exponent := Nat.pos_of_ne_zero nonzero
      have divides : candidate ∣ value := by
        have first := (remove_exponent_iff candidate two value 1 positive).mpr factorPositive
        simpa only [pow_one] using first
      have pp := trial_prime two positive noSmaller divides
      refine ⟨ih.positive, ?_, ?_, ?_, ih.cofactor_clear, work⟩
      · change (candidate ^ part.exponent * product tail.factors) * tail.cofactor = value
        rw [Nat.mul_assoc, ih.reconstruct, ← reconstruct]
      · intro prime exponent member
        rcases List.mem_cons.mp member with same | later
        · cases same
          exact ⟨pp, Nat.le_refl _, active.1, factorPositive, remove_prime_exponent candidate value pp positive⟩
        · obtain ⟨otherPrime, after, bounded, nonzeroExponent, exactExponent⟩ := ih.entries prime exponent later
          have different : prime ≠ candidate := Nat.ne_of_gt (rise.trans_le after)
          exact ⟨otherPrime, rise.le.trans after, bounded, nonzeroExponent,
            exactExponent.trans (remove_preserves_other_exponents candidate value prime pp positive different)⟩
      · apply List.pairwise_cons.mpr
        refine ⟨?_, ih.ordered⟩
        rintro ⟨prime, exponent⟩ member
        exact rise.trans_le (ih.entries prime exponent member).2.1
  · rename_i stopped
    exact finish_correct positive noSmaller stopped
  termination_by limit + 1 - candidate
  decreasing_by omega

theorem factor_correct (limit value : Nat) (positive : 0 < value) : Correct limit 2 value (factor limit value) :=
  scan_correct limit 2 (by decide) value (Or.inl rfl) positive (fun _ prime before => (Nat.not_lt_of_ge prime.two_le before).elim)

private theorem prime_dvd_entry (prime : Nat) (pp : prime.Prime) (factors : List (Nat × Nat))
    (divides : prime ∣ product factors) : ∃ q e, (q, e) ∈ factors ∧ prime ∣ q := by
  induction factors with
  | nil =>
    have impossible : prime ≤ 1 := Nat.le_of_dvd (by decide : 0 < 1) divides
    have := pp.two_le
    omega
  | cons pair rest ih =>
    obtain ⟨q, e⟩ := pair
    change prime ∣ q ^ e * product rest at divides
    rcases pp.dvd_mul.mp divides with head | tail
    · exact ⟨q, e, by simp, pp.dvd_of_dvd_pow head⟩
    · obtain ⟨q, e, member, factor⟩ := ih tail
      exact ⟨q, e, List.mem_cons_of_mem _ member, factor⟩

theorem factor_complete (limit value prime : Nat) (positive : 0 < value)
    (pp : prime.Prime) (bounded : prime ≤ limit) :
    (prime, value.factorization prime) ∈ (factor limit value).factors ↔ prime ∣ value := by
  let result := factor limit value
  have correct : Correct limit 2 value result := factor_correct limit value positive
  constructor
  · intro member
    have exponent := (correct.entries _ _ member).2.2.2.1
    have divides := (pp.pow_dvd_iff_le_factorization (Nat.ne_of_gt positive)).mpr
      (show 1 ≤ value.factorization prime from exponent)
    simpa only [pow_one] using divides
  · intro divides
    have split : prime ∣ product result.factors * result.cofactor := correct.reconstruct.symm ▸ divides
    rcases pp.dvd_mul.mp split with emitted | residual
    · obtain ⟨q, exponent, member, factorDivides⟩ := prime_dvd_entry prime pp result.factors emitted
      obtain ⟨qp, _, _, _, valuation⟩ := correct.entries q exponent member
      have same := (Nat.prime_dvd_prime_iff_eq pp qp).mp factorDivides
      subst q
      simpa only [valuation] using member
    · exact (correct.cofactor_clear prime pp bounded residual).elim

end Cryptopals.BoundedTrialPrimePowers
