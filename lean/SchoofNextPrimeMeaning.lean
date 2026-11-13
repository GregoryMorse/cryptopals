import SchoofNextPrimeProgram

set_option autoImplicit false
set_option Elab.async false

/-! Least-prime and full first-return/counter semantics. Existence is
transported from the already proved finite Bertrand search; it is not a
prime-density hypothesis and does not assert the later primorial bound. -/
namespace Cryptopals.SchoofNextPrimeMeaning

open SchoofNextPrimeProgram

theorem scan_return_iff (csharp : Bool) (upper current prime : Nat) :
    (scan csharp upper current).result = .ok prime ↔
      current ≤ prime ∧ prime ≤ upper ∧ Nat.Prime prime ∧
        ∀ candidate, current ≤ candidate → candidate < prime → ¬ Nat.Prime candidate := by
  rw [scan]
  dsimp only
  split
  · rename_i running
    split
    · rename_i accepted
      have actual := (SchoofTrialPrimeMeaning.natural_correct csharp current).mp accepted
      constructor
      · intro returned
        have same := Except.ok.inj returned
        subst prime
        exact ⟨Nat.le_refl _, running, actual, fun _ lower upper => by omega⟩
      · rintro ⟨lower, upper, isPrime, least⟩
        have same : current = prime := by
          by_contra different
          exact least current (Nat.le_refl _) (by omega) actual
        exact congrArg Except.ok same
    · rename_i rejected
      have notPrime : ¬ Nat.Prime current := fun prime => rejected ((SchoofTrialPrimeMeaning.natural_correct csharp current).mpr prime)
      rw [scan_return_iff csharp upper (current+1) prime]
      constructor
      · rintro ⟨lower, upper, isPrime, least⟩
        refine ⟨by omega, upper, isPrime, ?_⟩
        intro candidate begin before
        by_cases same : candidate = current
        · simpa only [same] using notPrime
        · exact least candidate (by omega) before
      · rintro ⟨lower, upper, isPrime, least⟩
        have different : prime ≠ current := fun same => notPrime (same ▸ isPrime)
        exact ⟨by omega, upper, isPrime, fun candidate begin before => least candidate (by omega) before⟩
  · rename_i stopped
    constructor
    · intro impossible
      cases impossible
    · rintro ⟨lower, upper, _, _⟩
      omega
termination_by upper+1-current
decreasing_by omega

theorem scan_exists (csharp : Bool) (upper current : Nat)
    (available : ∃ prime, current ≤ prime ∧ prime ≤ upper ∧ Nat.Prime prime) :
    ∃ prime, (scan csharp upper current).result = .ok prime := by
  rw [scan]
  dsimp only
  split
  · rename_i running
    split
    · exact ⟨current, rfl⟩
    · rename_i rejected
      obtain ⟨prime, lower, fits, isPrime⟩ := available
      have different : prime ≠ current := by
        intro same
        subst prime
        exact rejected ((SchoofTrialPrimeMeaning.natural_correct csharp current).mpr isPrime)
      exact scan_exists csharp upper (current+1) ⟨prime, by omega, fits, isPrime⟩
  · obtain ⟨prime, lower, upper, _⟩ := available
    omega
termination_by upper+1-current
decreasing_by omega

theorem scan_bounds (csharp : Bool) (upper current : Nat) :
    (scan csharp upper current).tested ≤ upper+1-current ∧
      current ≤ (scan csharp upper current).cursor ∧
      (scan csharp upper current).cursor ≤ max current (upper+1) := by
  rw [scan]
  dsimp only
  split
  · rename_i running
    split
    · dsimp only
      exact ⟨by omega, by omega, by omega⟩
    · have later := scan_bounds csharp upper (current+1)
      dsimp only
      exact ⟨by omega, by omega, by omega⟩
  · dsimp only
    exact ⟨by omega, by omega, by omega⟩
termination_by upper+1-current
decreasing_by omega

theorem scan_last_cursor (csharp : Bool) (upper current prime : Nat)
    (returned : (scan csharp upper current).result = .ok prime) :
    (scan csharp upper current).cursor = prime ∧ (scan csharp upper current).tested = prime+1-current := by
  rw [scan] at returned ⊢
  dsimp only at returned ⊢
  by_cases running : current ≤ upper
  · simp only [dite_eq_left running] at returned ⊢
    by_cases accepted : (SchoofTrialPrimeProgram.compute csharp (current : Int)).prime = true
    · simp only [ite_eq_left accepted] at returned ⊢
      have same := Except.ok.inj returned
      subst prime
      exact ⟨rfl, by omega⟩
    · simp only [ite_eq_right accepted] at returned ⊢
      have later := scan_last_cursor csharp upper (current+1) prime returned
      have range := (scan_return_iff csharp upper (current+1) prime).mp returned
      exact ⟨later.1, by omega⟩
  · simp only [dite_eq_right running] at returned
    cases returned
termination_by upper+1-current
decreasing_by omega

theorem available_interval (previous : Nat) (positive : 0 < previous) :
    ∃ prime, previous+1 ≤ prime ∧ prime ≤ 2*previous ∧ Nat.Prime prime := by
  obtain ⟨prime, returned⟩ := SchoofPrimeSearch.next_prime_exists previous positive
  obtain ⟨actual, lower, upper⟩ := SchoofPrimeSearch.next_prime_properties previous prime returned
  exact ⟨prime, by omega, upper, actual⟩

theorem compute_completes (csharp : Bool) (previous : Int) (positive : 1 ≤ previous)
    (representable : csharp = true → 2*previous.toNat ≤ 2147483647) :
    ∃ prime, (compute csharp previous).result = .ok prime ∧ Nat.Prime prime ∧
      previous.toNat < prime ∧ prime ≤ 2*previous.toNat ∧
      ∀ candidate, previous.toNat < candidate → candidate < prime → ¬ Nat.Prime candidate := by
  have invalid : ¬ previous < 1 := by omega
  have safe : ¬ (csharp = true ∧ 2147483647 < 2*previous.toNat) := by
    rintro ⟨host, overflow⟩
    have room := representable host
    omega
  obtain ⟨prime, returned⟩ := scan_exists csharp (2*previous.toNat) (previous.toNat+1)
    (available_interval previous.toNat (by omega))
  have meaning := (scan_return_iff csharp (2*previous.toNat) (previous.toNat+1) prime).mp returned
  refine ⟨prime, ?_, meaning.2.2.1, by omega, meaning.2.1, ?_⟩
  · simpa only [compute, invalid, safe, ↓reduceIte] using returned
  · intro candidate lower upper
    exact meaning.2.2.2 candidate (by omega) upper

theorem compute_counts (csharp : Bool) (previous : Int) (positive : 1 ≤ previous)
    (representable : csharp = true → 2*previous.toNat ≤ 2147483647) :
    (compute csharp previous).tested ≤ previous.toNat ∧
      previous.toNat+1 ≤ (compute csharp previous).cursor ∧
      (compute csharp previous).cursor ≤ 2*previous.toNat+1 := by
  have invalid : ¬ previous < 1 := by omega
  have safe : ¬ (csharp = true ∧ 2147483647 < 2*previous.toNat) := by
    rintro ⟨host, overflow⟩
    have room := representable host
    omega
  have bounds := scan_bounds csharp (2*previous.toNat) (previous.toNat+1)
  simp only [compute, invalid, safe, ↓reduceIte]
  exact ⟨by omega, bounds.2.1, by omega⟩

theorem returned_properties (csharp : Bool) (previous : Int) (prime : Nat)
    (returned : (compute csharp previous).result = .ok prime) :
    1 ≤ previous ∧ (csharp = true → 2*previous.toNat ≤ 2147483647) ∧
      Nat.Prime prime ∧ previous.toNat < prime ∧ prime ≤ 2*previous.toNat ∧
      ∀ candidate, previous.toNat < candidate → candidate < prime → ¬ Nat.Prime candidate := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · rename_i positive
    split at returned
    · cases returned
    · rename_i safe
      have meaning := (scan_return_iff csharp (2*previous.toNat) (previous.toNat+1) prime).mp returned
      exact ⟨by omega, fun host => by by_contra overflow; exact safe ⟨host, by omega⟩,
        meaning.2.2.1, by omega, meaning.2.1, fun candidate lower upper => meaning.2.2.2 candidate (by omega) upper⟩

end Cryptopals.SchoofNextPrimeMeaning
