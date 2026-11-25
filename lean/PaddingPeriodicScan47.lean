import PaddingPeriodicSeparation47
import PaddingSourceScan
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingPeriodicScan47

open PaddingIntervals PaddingPeriodicSeparation47 PaddingSourceScan

/-- If an accepted query occurs within the scan budget, the linear scan finds
the first accepted query no later than that witness. -/
theorem scan_finds_before_witness (oracle : Int → Bool) (first witness : Int)
    (fuel : Nat) (within : first ≤ witness ∧ witness < first + (fuel : Int))
    (accepted : oracle witness = true) :
    ∃ hit,
      (scan oracle first (first + (fuel : Int) - 1) fuel).answer = some hit ∧
      first ≤ hit ∧ hit ≤ witness ∧ oracle hit = true := by
  let last := first + (fuel : Int) - 1
  have witness_le : witness ≤ last := by dsimp [last]; omega
  cases found : (scan oracle first last fuel).answer with
  | none =>
      have absent := absent_properties oracle first last fuel found
      have full : (last - first + 1).toNat = fuel := by
        dsimp [last]
        omega
      have calls : (scan oracle first last fuel).calls = fuel := by
        simpa only [full, Nat.min_self] using absent.1
      have rejected := absent.2 witness within.1 (by rw [calls]; exact within.2)
      simp [accepted] at rejected
  | some hit =>
      have props := found_properties oracle first last hit fuel found
      have before : hit ≤ witness := by
        by_cases before : hit ≤ witness
        · exact before
        · have rejected := props.2.2.2.2 witness within.1 (by omega)
          simp [accepted] at rejected
      exact ⟨hit, rfl, props.1, before, props.2.2.1⟩

/-- A full-period scan finds an accepted query before some separating query;
the first accepted query need not itself separate the rival. -/
theorem scan_finds_accepted_in_period
    (message rival inverse modulus b start : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ modulus)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalRival : 0 ≤ rival ∧ rival < modulus)
    (different : message ≠ rival)
    (inverseLaw : (message * inverse) % modulus = 1) :
    ∃ hit witness,
      (scan (fun query => decide (PrefixAccepted (message * query) modulus b))
        start (start + (modulus.toNat : Int) - 1) modulus.toNat).answer = some hit ∧
      start ≤ hit ∧ hit ≤ witness ∧ witness < start + modulus ∧
      PrefixAccepted (message * hit) modulus b ∧
      ¬ PrefixAccepted (rival * witness) modulus b := by
  obtain ⟨witness, lower, upper, accepted, rejected⟩ :=
    separating_query_exists_in_every_period message rival inverse modulus b start
      largeB even wide canonicalMessage canonicalRival different inverseLaw
  have positive : 0 < modulus := by omega
  have cast_modulus : (modulus.toNat : Int) = modulus := by omega
  obtain ⟨hit, found, hit_lower, hit_upper, hit_accepted⟩ :=
    scan_finds_before_witness
      (fun query => decide (PrefixAccepted (message * query) modulus b))
      start witness modulus.toNat
      (by rw [cast_modulus]; exact ⟨lower, upper⟩)
      (by simpa using accepted)
  exact ⟨hit, witness, found, hit_lower, hit_upper, upper,
    by simpa using hit_accepted, rejected⟩

end Cryptopals.PaddingPeriodicScan47
