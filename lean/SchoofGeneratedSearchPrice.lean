import SchoofClassicalSelectorPublic

set_option autoImplicit false
set_option Elab.async false

/-! Price only the actual raw searches at the classical counter join.
Selection administration already belongs to the complete counter budget;
it is neither free nor paid a second time by this extra-search allowance. -/
namespace Cryptopals.SchoofGeneratedSearchPrice

open SchoofClassicalSelectorProgram

def fee (csharp : Bool) (previous : Nat) : Nat := (SchoofNextPrimeProgram.compute csharp (previous : Int)).work

def budget (csharp : Bool) (target cutoff : Nat) : Nat :=
  allowance target*SchoofNextPrimeWork.budget csharp (cutoff : Int)

attribute [local irreducible] loop SchoofNextPrimeProgram.compute

theorem loop_sum (csharp : Bool) (field target fuel current modulus count : Nat) :
    (loop csharp field target fuel current modulus count).searchWork =
      ((loop csharp field target fuel current modulus count).visited.map (fee csharp)).sum := by
  induction fuel generalizing current modulus count with
  | zero => rw [loop]; split <;> rfl
  | succ fuel ih =>
      rw [loop]
      dsimp only
      split
      · rfl
      · split
        · simp only [fee, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, Nat.add_zero]
        · rename_i next returned
          have later := ih next (if current = field then modulus else modulus*current) (if current = field then count else count+1)
          simpa only [fee, List.map_cons, List.sum_cons] using congrArg ((SchoofNextPrimeProgram.compute csharp (current : Int)).work + ·) later

theorem compute_sum (csharp : Bool) (field target : Nat) :
    (compute csharp field target).searchWork = ((compute csharp field target).visited.map (fee csharp)).sum :=
  loop_sum csharp field target (allowance target) 2 1 0

theorem list_cost (csharp : Bool) (cutoff : Nat) (values : List Nat) (bounded : ∀ q ∈ values, q ≤ cutoff) :
    (values.map (fee csharp)).sum ≤ values.length*SchoofNextPrimeWork.budget csharp (cutoff : Int) := by
  induction values with
  | nil => simp only [List.map_nil, List.sum_nil, List.length_nil, Nat.zero_mul, le_refl]
  | cons first rest ih =>
      have paid := (SchoofNextPrimeWork.complete_cost csharp (first : Int)).trans
        (SchoofNextPrimeWork.budget_mono csharp first cutoff (bounded first List.mem_cons_self))
      have later := ih (fun q member => bounded q (List.mem_cons_of_mem first member))
      simp only [fee, List.map_cons, List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

theorem generated_cost (csharp : Bool) (field target cutoff : Nat) (values : List Nat)
    (completed : SchoofClassicalSelectorPublic.Completed csharp field target cutoff values) :
    (compute csharp field target).searchWork ≤ budget csharp target cutoff := by
  rw [compute_sum]
  exact (list_cost csharp cutoff (compute csharp field target).visited completed.meaning.bounded).trans
    (Nat.mul_le_mul_right _ completed.meaning.length)

end Cryptopals.SchoofGeneratedSearchPrice
