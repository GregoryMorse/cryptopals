import SchoofClassicalSelectorDomain

set_option autoImplicit false
set_option Elab.async false

/-! The finite recursion allowance is sufficient for the actual classical
while traversal. One possible characteristic skip is charged by a state
potential; every other visit multiplies the positive modulus by at least two. -/
namespace Cryptopals.SchoofClassicalSelectorMeaning

open SchoofClassicalSelectorProgram SchoofClassicalSelectorDomain

def Valid (field lower modulus : Nat) : List Nat → Prop
  | [] => True
  | prime :: rest => Nat.Prime prime ∧ lower ≤ prime ∧ prime ≠ field ∧ modulus.Coprime prime ∧
      Valid field (prime+1) (modulus*prime) rest

theorem valid_weaken (field before after modulus : Nat) (values : List Nat) (within : before ≤ after)
    (valid : Valid field after modulus values) : Valid field before modulus values := by
  cases values with
  | nil => trivial
  | cons prime rest => exact ⟨valid.1, within.trans valid.2.1, valid.2.2⟩

structure Meaning (field target cutoff current modulus fuel : Nat) (report : Report) (values : List Nat) : Prop where
  returned : report.result = .ok values
  valid : Valid field current modulus values
  product : report.modulus = modulus*values.prod
  appended : report.appended = values.length
  visits : report.visited.length = report.appended+report.skipped
  filtered : report.visited.filter (fun prime => prime ≠ field) = values
  wide : 2*target < report.modulus
  length : report.visited.length ≤ fuel
  domain : Domain field target cutoff report.current report.modulus
  bounded : ∀ prime ∈ report.visited, prime ≤ cutoff
  currentLower : current ≤ report.current

attribute [local irreducible] loop SchoofNextPrimeProgram.compute

theorem stopped_meaning (csharp : Bool) (field target cutoff fuel current modulus count : Nat)
    (domain : Domain field target cutoff current modulus) (wide : 2*target < modulus) :
    Meaning field target cutoff current modulus fuel (loop csharp field target fuel current modulus count) [] := by
  rw [stopped csharp field target fuel current modulus count wide]
  exact ⟨rfl, trivial, by simp only [List.prod_nil, Nat.mul_one], rfl, rfl, rfl, wide,
    by simp only [List.length_nil, Nat.zero_le], domain, (fun prime member => by cases member), Nat.le_refl _⟩

theorem loop_complete (csharp : Bool) (field target cutoff fuel current modulus count : Nat)
    (domain : Domain field target cutoff current modulus)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 2*cutoff ≤ 2147483647)
    (enough : 2*target < 2^(fuel-remaining field current)*modulus) :
    ∃ values, Meaning field target cutoff current modulus fuel
      (loop csharp field target fuel current modulus count) values := by
  induction fuel generalizing current modulus count with
  | zero =>
      have stopped : 2*target < modulus := by simpa only [Nat.zero_sub, Nat.pow_zero, Nat.one_mul] using enough
      exact ⟨[], stopped_meaning csharp field target cutoff 0 current modulus count domain stopped⟩
  | succ fuel ih =>
      by_cases stopped : 2*target < modulus
      · exact ⟨[], stopped_meaning csharp field target cutoff (fuel+1) current modulus count domain stopped⟩
      · have consumed := narrow_current field target cutoff current modulus domain wide (by omega)
        obtain ⟨next, returned, lower, _, coprime, nextDomain⟩ := advance csharp field target cutoff current modulus domain wide (by omega) room
        by_cases same : current = field
        · have potential := skipped_remaining field current next same lower
          rw [ite_eq_left same] at nextDomain
          have nextEnough : 2*target < 2^(fuel-remaining field next)*modulus := by
            simpa only [potential.1, potential.2, Nat.add_sub_cancel, Nat.sub_zero] using enough
          obtain ⟨values, later⟩ := ih next modulus count nextDomain nextEnough
          refine ⟨values, ?_⟩
          rw [loop]
          simp only [ite_eq_right stopped, returned, ite_eq_left same]
          refine ⟨later.returned, valid_weaken field current next modulus values (by omega) later.valid,
            later.product, ?_, ?_, ?_, later.wide, ?_, later.domain, ?_, ?_⟩
          · simpa only [Nat.add_zero] using later.appended
          · simp only [List.length_cons]
            have visits := later.visits
            omega
          · simpa only [List.filter_cons, same, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true, ↓reduceIte] using later.filtered
          · simp only [List.length_cons]
            have length := later.length
            omega
          · intro prime member
            rcases List.mem_cons.mp member with equal | tail
            · simpa only [equal] using consumed
            · exact later.bounded prime tail
          · exact Nat.le_trans (by omega) later.currentLower
        · rw [ite_eq_right same] at nextDomain
          have monotone := remaining_mono field current next (by omega)
          have exponent : fuel+1-remaining field current ≤ (fuel-remaining field next)+1 := by omega
          have powers : 2^(fuel+1-remaining field current) ≤ 2^((fuel-remaining field next)+1) :=
            Nat.pow_le_pow_right (by decide) exponent
          have nextEnough : 2*target < 2^(fuel-remaining field next)*(modulus*current) := by
            apply enough.trans_le
            calc
              2^(fuel+1-remaining field current)*modulus ≤ 2^((fuel-remaining field next)+1)*modulus := Nat.mul_le_mul_right _ powers
              _ = 2^(fuel-remaining field next)*(modulus*2) := by ring
              _ ≤ 2^(fuel-remaining field next)*(modulus*current) := Nat.mul_le_mul_left _ (Nat.mul_le_mul_left _ domain.two)
          obtain ⟨tail, later⟩ := ih next (modulus*current) (count+1) nextDomain nextEnough
          refine ⟨current :: tail, ?_⟩
          rw [loop]
          simp only [ite_eq_right stopped, returned, ite_eq_right same]
          refine ⟨?_, ⟨domain.prime, Nat.le_refl _, same, coprime,
              valid_weaken field (current+1) next (modulus*current) tail (by omega) later.valid⟩,
            ?_, ?_, ?_, ?_, later.wide, ?_, later.domain, ?_, ?_⟩
          · rw [later.returned]
            rfl
          · simpa only [List.prod_cons, Nat.mul_assoc] using later.product
          · simp only [List.length_cons]
            have appended := later.appended
            omega
          · simp only [List.length_cons]
            have visits := later.visits
            omega
          · simpa only [List.filter_cons, ne_eq, same, not_false_eq_true, decide_true, ↓reduceIte] using congrArg (current :: ·) later.filtered
          · simp only [List.length_cons]
            have length := later.length
            omega
          · intro prime member
            rcases List.mem_cons.mp member with equal | belongs
            · simpa only [equal] using consumed
            · exact later.bounded prime belongs
          · exact Nat.le_trans (by omega) later.currentLower

theorem compute_complete (csharp : Bool) (field target cutoff : Nat) (valid : 3 ≤ field) (cutoffLarge : 2 ≤ cutoff)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 2*cutoff ≤ 2147483647) :
    ∃ values, Meaning field target cutoff 2 1 (allowance target) (compute csharp field target) values := by
  have possible : 2 ≤ field := by omega
  have enough : 2*target < 2^(allowance target-remaining field 2)*1 := by
    simpa only [allowance, remaining, possible, ↓reduceIte, Nat.add_sub_cancel, Nat.mul_one] using Nat.lt_size_self (2*target)
  exact loop_complete csharp field target cutoff (allowance target) 2 1 0 (initial field target cutoff cutoffLarge) wide room enough

end Cryptopals.SchoofClassicalSelectorMeaning
