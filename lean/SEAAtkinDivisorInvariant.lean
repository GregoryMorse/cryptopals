import SEAAtkinDivisorStrip

set_option autoImplicit false
set_option Elab.async false

/-! The invariant that makes shrinking trial division a primality proof:
no prime below the next tested divisor divides the current residual. -/
namespace Cryptopals.SEAAtkinDivisorInvariant

def Rough (divisor value : Nat) : Prop :=
  ∀ q : Nat,q.Prime→q<divisor→¬q∣value

theorem initial (value : Nat) : Rough 2 value := by
  intro q prime smaller
  have := prime.two_le
  omega

theorem appended_prime (divisor value : Nat) (lower : 2≤divisor) (rough : Rough divisor value)
    (divides : divisor∣value) : divisor.Prime := by
  obtain ⟨q,prime,member⟩ := Nat.exists_prime_and_dvd (by omega : divisor≠1)
  have bound := Nat.le_of_dvd (by omega : 0<divisor) member
  rcases lt_or_eq_of_le bound with smaller | same
  · exact False.elim (rough q prime smaller (member.trans divides))
  · simpa only [same] using prime

theorem advance_without (divisor value : Nat) (rough : Rough divisor value) (nondivisor : ¬divisor∣value) :
    Rough (divisor+1) value := by
  intro q prime smaller
  by_cases before : q<divisor
  · exact rough q prime before
  · have same : q=divisor := by omega
    simpa only [same] using nondivisor

theorem advance_strip (divisor value : Nat) (lower : 2≤divisor) (positive : 0<value)
    (rough : Rough divisor value) : Rough (divisor+1) (SEAAtkinDivisorStrip.compute divisor value lower positive).residue := by
  intro q prime smaller member
  by_cases before : q<divisor
  · exact rough q prime before (member.trans (SEAAtkinDivisorStrip.residue_dvd divisor value lower positive))
  · have same : q=divisor := by omega
    exact (SEAAtkinDivisorStrip.basic divisor value lower positive).2.2 (same ▸ member)

theorem final_prime (divisor value : Nat) (large : 1<value) (rough : Rough divisor value)
    (stopped : value<divisor*divisor) : value.Prime := by
  by_contra composite
  have prime := Nat.minFac_prime (by omega : value≠1)
  have square := Nat.minFac_sq_le_self (by omega : 0<value) composite
  have smaller : value.minFac<divisor := by nlinarith
  exact rough value.minFac prime smaller (Nat.minFac_dvd value)

theorem final_lower (divisor value : Nat) (rough : Rough divisor value) (prime : value.Prime) : divisor≤value := by
  by_contra smaller
  exact rough value prime (by omega) (dvd_refl value)

theorem first_division (divisor value : Nat) (lower : 2≤divisor) (positive : 0<value) (divides : divisor∣value) :
    1≤(SEAAtkinDivisorStrip.compute divisor value lower positive).divisions := by
  rw [SEAAtkinDivisorStrip.compute,dite_eq_left (Nat.mod_eq_zero_of_dvd divides)]
  dsimp only
  omega

end Cryptopals.SEAAtkinDivisorInvariant
