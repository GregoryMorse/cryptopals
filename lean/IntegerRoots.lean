import Std

namespace Cryptopals.IntegerRoots

/-- Binary search for the floor cube root. Runtime examples use integer Newton. -/
def between (value low high : Nat) : Nat :=
  if close : high ≤ low + 1 then low
  else
    let middle := (low + high) / 2
    if middle^3 ≤ value then between value middle high
    else between value low middle
termination_by high - low
decreasing_by all_goals omega

theorem between_bounds (value low high : Nat)
    (lower : low^3 ≤ value) (upper : value < high^3) :
    (between value low high)^3 ≤ value ∧ value < (between value low high + 1)^3 := by
  have ordered : low < high := by
    by_cases holds : low < high
    · exact holds
    have contrary := holds
    have := Nat.pow_le_pow_left (by omega : high ≤ low) 3
    omega
  induction distance : high - low using Nat.strongRecOn generalizing low high with
  | ind distance ih =>
      rw [between]
      split
      · rename_i close
        have equal : high = low + 1 := by omega
        exact ⟨lower, by simpa [equal] using upper⟩
      · rename_i close
        dsimp only
        split
        · rename_i fits
          exact ih (high - (low + high) / 2) (by omega)
            ((low + high) / 2) high fits upper (by omega) rfl
        · rename_i exceeds
          exact ih ((low + high) / 2 - low) (by omega)
            low ((low + high) / 2) lower (by omega) (by omega) rfl

def cubeRoot (value : Nat) := between value 0 (value + 1)

theorem cube_root_bounds (value : Nat) :
    (cubeRoot value)^3 ≤ value ∧ value < (cubeRoot value + 1)^3 := by
  unfold cubeRoot
  apply between_bounds
  · simp
  · have growth := Nat.le_pow (a := value + 1) (by decide : 0 < 3)
    omega

theorem exact_cube (message : Nat) : cubeRoot (message^3) = message := by
  have bounds := cube_root_bounds (message^3)
  have lower : cubeRoot (message^3) ≤ message := by
    by_cases holds : cubeRoot (message^3) ≤ message
    · exact holds
    have contrary := holds
    have := Nat.pow_lt_pow_left (by omega : message < cubeRoot (message^3)) (by decide : 3 ≠ 0)
    omega
  have upper : message < cubeRoot (message^3) + 1 := by
    by_cases holds : message < cubeRoot (message^3) + 1
    · exact holds
    have contrary := holds
    have := Nat.pow_le_pow_left (by omega : cubeRoot (message^3) + 1 ≤ message) 3
    omega
  omega

theorem erratum_unreduced_root : cubeRoot 2703 = 13 := by decide +kernel
theorem adjacent_cubes : (cubeRoot 7, cubeRoot 8, cubeRoot 9) = (1, 2, 2) := by decide +kernel

end Cryptopals.IntegerRoots
