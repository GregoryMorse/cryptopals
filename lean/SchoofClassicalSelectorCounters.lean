import SchoofClassicalSelectorMeaning
import SchoofSelectorSearchBounds

set_option autoImplicit false
set_option Elab.async false

/-! All actual classical visits are ordered primes. At most one is the
characteristic, and every visit pays one raw search, including the last.
Candidate-test bounds retain all rejected composites and that unused call. -/
namespace Cryptopals.SchoofClassicalSelectorCounters

open SchoofClassicalSelectorProgram SchoofClassicalSelectorDomain

structure TraceFacts (field cutoff current : Nat) (report : Report) : Prop where
  primes : ∀ prime ∈ report.visited, Nat.Prime prime
  lower : ∀ prime ∈ report.visited, current ≤ prime
  final : ∀ prime ∈ report.visited, prime < report.current
  ordered : report.visited.Pairwise (· < ·)
  skipped : report.skipped ≤ remaining field current
  tested : report.tested ≤ cutoff*report.visited.length
  currentLower : current ≤ report.current

private theorem empty_facts (field cutoff current modulus work searchWork : Nat)
    (result : Except SchoofNextPrimeProgram.Failure (List Nat)) :
    TraceFacts field cutoff current ⟨result, current, modulus, 0, 0, [], 0, searchWork, work⟩ :=
  ⟨(fun prime member => by cases member), (fun prime member => by cases member),
    (fun prime member => by cases member), by constructor, Nat.zero_le _, by simp only [List.length_nil, Nat.mul_zero, le_refl], Nat.le_refl _⟩

attribute [local irreducible] loop SchoofNextPrimeProgram.compute

theorem loop_facts (csharp : Bool) (field target cutoff fuel current modulus count : Nat)
    (domain : Domain field target cutoff current modulus)
    (wide : 2*target < SchoofPrimeProductFinite.product cutoff field)
    (room : csharp = true → 2*cutoff ≤ 2147483647) :
    TraceFacts field cutoff current (loop csharp field target fuel current modulus count) := by
  induction fuel generalizing current modulus count with
  | zero =>
      rw [loop]
      split <;> exact empty_facts field cutoff current modulus _ 0 _
  | succ fuel ih =>
      rw [loop]
      dsimp only
      split
      · exact empty_facts field cutoff current modulus _ 0 _
      · rename_i narrow
        have consumed := narrow_current field target cutoff current modulus domain wide (by omega)
        obtain ⟨next, returned, lower, _, _, nextDomain⟩ := advance csharp field target cutoff current modulus domain wide (by omega) room
        have later := ih next (if current = field then modulus else modulus*current)
          (if current = field then count else count+1) nextDomain
        have paid := (SchoofNextPrimeMeaning.compute_counts csharp (current : Int) (by have two := domain.two; omega)
          (fun host => by have fits := room host; simp only [Int.toNat_natCast]; omega)).1
        simp only [Int.toNat_natCast] at paid
        have skipBound : (loop csharp field target fuel next (if current = field then modulus else modulus*current)
            (if current = field then count else count+1)).skipped+(if current = field then 1 else 0) ≤ remaining field current := by
          have skipped := later.skipped
          by_cases same : current = field
          · have potential := skipped_remaining field current next same lower
            rw [potential.2] at skipped
            simp only [ite_eq_left same, potential.1] at skipped ⊢
            omega
          · have potential := remaining_mono field current next (by omega)
            simp only [ite_eq_right same, Nat.add_zero] at skipped ⊢
            omega
        simp only [returned]
        refine ⟨?_, ?_, ?_, ?_, skipBound, ?_, ?_⟩
        · intro prime member
          rcases List.mem_cons.mp member with same | belongs
          · simpa only [same] using domain.prime
          · exact later.primes prime belongs
        · intro prime member
          rcases List.mem_cons.mp member with same | belongs
          · simpa only [same] using Nat.le_refl current
          · exact Nat.le_trans (by omega) (later.lower prime belongs)
        · intro prime member
          rcases List.mem_cons.mp member with same | belongs
          · subst prime
            exact Nat.lt_of_lt_of_le lower later.currentLower
          · exact later.final prime belongs
        · exact List.pairwise_cons.mpr ⟨fun prime member => by have after := later.lower prime member; omega, later.ordered⟩
        · simp only [List.length_cons, Nat.mul_add, Nat.mul_one]
          have tested := later.tested
          omega
        · exact Nat.le_trans (by omega) later.currentLower

theorem valid_lower (field lower modulus : Nat) (values : List Nat)
    (valid : SchoofClassicalSelectorMeaning.Valid field lower modulus values) : ∀ prime ∈ values, lower ≤ prime := by
  induction values generalizing lower modulus with
  | nil => intro prime member; cases member
  | cons first rest ih =>
      intro prime member
      rcases List.mem_cons.mp member with same | belongs
      · simpa only [same] using valid.2.1
      · have after := ih (first+1) (modulus*first) valid.2.2.2.2 prime belongs
        have before := valid.2.1
        omega

theorem valid_increasing (field lower modulus : Nat) (values : List Nat)
    (valid : SchoofClassicalSelectorMeaning.Valid field lower modulus values) : values.Pairwise (· < ·) := by
  induction values generalizing lower modulus with
  | nil => constructor
  | cons prime rest ih =>
      refine List.pairwise_cons.mpr ⟨?_, ih (prime+1) (modulus*prime) valid.2.2.2.2⟩
      intro later member
      have after := valid_lower field (prime+1) (modulus*prime) rest valid.2.2.2.2 later member
      omega

end Cryptopals.SchoofClassicalSelectorCounters
