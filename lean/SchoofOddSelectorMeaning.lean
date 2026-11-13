import SchoofOddSelectorDomain

set_option autoImplicit false
set_option Elab.async false

/-! The actual source fuel is sufficient; every output is a generated
consecutive permitted-prime prefix with exact product, coprimality,
strict width, original-input bounds and paid transition provenance. -/
namespace Cryptopals.SchoofOddSelectorMeaning

open SchoofOddSelectorProgram SchoofOddSelectorDomain

attribute [local irreducible] loop SchoofNextAuxiliaryProgram.compute

structure Meaning (field target cutoff previous modulus fuel : Nat) (report : Report) (values : List Nat) : Prop where
  returned : report.result = .ok values
  valid : SchoofPrimeSearch.ValidPrefix field previous modulus values
  product : report.modulus = modulus*values.prod
  appended : report.appended = values.length
  wide : 2*target < report.modulus
  length : values.length ≤ fuel
  domain : Domain field target cutoff report.previous report.modulus
  bounded : ∀ prime ∈ values, prime ≤ cutoff

theorem loop_complete (csharp : Bool) (field target cutoff capacity fuel previous modulus count : Nat)
    (domain : Domain field target cutoff previous modulus)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 4*cutoff ≤ 2147483647)
    (enough : 2*target < 2^fuel*modulus) :
    ∃ values, Meaning field target cutoff previous modulus fuel
      (loop csharp field target capacity fuel previous modulus count) values := by
  induction fuel generalizing previous modulus count with
  | zero =>
      have stopped : 2*target < modulus := by simpa only [Nat.pow_zero, Nat.one_mul] using enough
      refine ⟨[], ?_⟩
      rw [loop]
      simp only [ite_eq_left stopped]
      exact ⟨rfl, trivial, by simp only [List.prod_nil, Nat.mul_one], rfl, stopped, Nat.le_refl _, domain,
        fun prime member => by cases member⟩
  | succ fuel ih =>
      by_cases stopped : 2*target < modulus
      · refine ⟨[], ?_⟩
        rw [loop]
        simp only [ite_eq_left stopped]
        exact ⟨rfl, trivial, by simp only [List.prod_nil, Nat.mul_one], rfl, stopped, by simp only [List.length_nil, Nat.zero_le],
          domain, fun prime member => by cases member⟩
      · obtain ⟨prime, returned, actual, lower, upper, different, coprime, next⟩ :=
          advance csharp field target cutoff previous modulus domain wide (by omega) room
        have nextEnough : 2*target < 2^fuel*(modulus*prime) := by
          apply enough.trans_le
          calc
            2^(fuel+1)*modulus = 2^fuel*(modulus*2) := by ring
            _ ≤ 2^fuel*(modulus*prime) := Nat.mul_le_mul_left _ (Nat.mul_le_mul_left _ actual.two_le)
        obtain ⟨tail, later⟩ := ih prime (modulus*prime) (count+1) next nextEnough
        have appended := later.appended
        refine ⟨prime :: tail, ?_⟩
        rw [loop]
        simp only [ite_eq_right stopped, returned]
        refine ⟨?_, ⟨actual, lower, upper, different, coprime, later.valid⟩, ?_, ?_, later.wide, ?_, later.domain, ?_⟩
        · rw [later.returned]
          rfl
        · simpa only [List.prod_cons, Nat.mul_assoc] using later.product
        · simp only [List.length_cons]
          omega
        · simp only [List.length_cons]
          have length := later.length
          omega
        · intro item member
          rcases List.mem_cons.mp member with same | belongs
          · subst item
            exact next.within
          · exact later.bounded item belongs

theorem compute_complete (csharp : Bool) (field target cutoff : Nat) (valid : 5 ≤ field) (cutoffLarge : 2 ≤ cutoff)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 4*cutoff ≤ 2147483647)
    (fuelFits : csharp = true → fuel target ≤ 2147483647) :
    ∃ values, Meaning field target cutoff 2 1 (fuel target) (compute csharp field target) values := by
  have enough : 2*target < 2^(fuel target)*1 := by
    simpa only [fuel, Nat.mul_one] using Nat.lt_size_self (2*target)
  obtain ⟨values, meaning⟩ := loop_complete csharp field target cutoff (fuel target) (fuel target) 2 1 0
    (initial field target cutoff cutoffLarge) wide room enough
  have allowed : ¬ field < 5 := by omega
  have safe : ¬ (csharp = true ∧ 2147483647 < fuel target) := by
    rintro ⟨host, overflow⟩
    have fits := fuelFits host
    omega
  refine ⟨values, ?_⟩
  simp only [compute, allowed, safe, ↓reduceIte]
  exact ⟨meaning.returned, meaning.valid, meaning.product, meaning.appended, meaning.wide,
    meaning.length, meaning.domain, meaning.bounded⟩

end Cryptopals.SchoofOddSelectorMeaning
