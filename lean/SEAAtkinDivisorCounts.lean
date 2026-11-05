import SEAAtkinDivisorPrograms

set_option autoImplicit false
set_option Elab.async false

/-! Global source-derived bounds: the residual decreases, candidate
increments stop at the square root, and division-bit potential telescopes
across every inner-loop invocation. Output size is logarithmic. -/
namespace Cryptopals.SEAAtkinDivisorCounts

open SEAAtkinDivisorPrograms SEAAtkinDivisorPrices

theorem loop_domain (csharp : Bool) (value divisor : Nat) (lower : 2≤divisor) :
    (loop csharp value divisor lower).residue≤value ∧
      (0<value→0<(loop csharp value divisor lower).residue) := by
  rw [loop]
  split
  · rename_i active
    split
    · rename_i divisible
      have stripped := SEAAtkinDivisorStrip.basic divisor value lower (running_domain csharp value divisor lower active).1
      have later := loop_domain csharp
        (SEAAtkinDivisorStrip.compute divisor value lower (running_domain csharp value divisor lower active).1).residue
        (divisor+1) (by omega)
      exact ⟨later.1.trans stripped.1,fun _ => later.2 stripped.2.1⟩
    · exact loop_domain csharp value (divisor+1) (by omega)
  · exact ⟨Nat.le_refl _,fun positive => positive⟩
termination_by value+2-divisor
decreasing_by
  all_goals have active : running csharp value divisor := by assumption
  · exact step_decrease csharp value divisor _ lower active
      (SEAAtkinDivisorStrip.basic divisor value lower (running_domain csharp value divisor lower active).1).1
  · exact step_decrease csharp value divisor value lower active (Nat.le_refl _)

theorem loop_rounds (csharp : Bool) (value divisor : Nat) (lower : 2≤divisor) :
    (loop csharp value divisor lower).rounds≤Nat.sqrt value+1-divisor := by
  rw [loop]
  split
  · rename_i active
    have square := (running_iff csharp value divisor (by omega : 0<divisor)).mp active
    have root : divisor≤Nat.sqrt value := Nat.le_sqrt.mpr square
    split
    · rename_i divisible
      have stripped := SEAAtkinDivisorStrip.basic divisor value lower (running_domain csharp value divisor lower active).1
      have later := loop_rounds csharp
        (SEAAtkinDivisorStrip.compute divisor value lower (running_domain csharp value divisor lower active).1).residue
        (divisor+1) (by omega)
      have smaller := Nat.sqrt_le_sqrt stripped.1
      dsimp only
      omega
    · have later := loop_rounds csharp value (divisor+1) (by omega)
      dsimp only
      omega
  · dsimp only; omega
termination_by value+2-divisor
decreasing_by
  all_goals have active : running csharp value divisor := by assumption
  · exact step_decrease csharp value divisor _ lower active
      (SEAAtkinDivisorStrip.basic divisor value lower (running_domain csharp value divisor lower active).1).1
  · exact step_decrease csharp value divisor value lower active (Nat.le_refl _)

theorem loop_division_potential (csharp : Bool) (value divisor : Nat) (lower : 2≤divisor) :
    (loop csharp value divisor lower).divisions+(loop csharp value divisor lower).residue.size≤value.size := by
  rw [loop]
  split
  · rename_i active
    split
    · rename_i divisible
      have stripped := SEAAtkinDivisorStrip.division_potential divisor value lower (running_domain csharp value divisor lower active).1
      have later := loop_division_potential csharp
        (SEAAtkinDivisorStrip.compute divisor value lower (running_domain csharp value divisor lower active).1).residue
        (divisor+1) (by omega)
      dsimp only
      omega
    · exact loop_division_potential csharp value (divisor+1) (by omega)
  · dsimp only; omega
termination_by value+2-divisor
decreasing_by
  all_goals have active : running csharp value divisor := by assumption
  · exact step_decrease csharp value divisor _ lower active
      (SEAAtkinDivisorStrip.basic divisor value lower (running_domain csharp value divisor lower active).1).1
  · exact step_decrease csharp value divisor value lower active (Nat.le_refl _)

theorem loop_length (csharp : Bool) (value divisor : Nat) (lower : 2≤divisor) :
    (loop csharp value divisor lower).factors.length≤(loop csharp value divisor lower).divisions+
      (if 1<(loop csharp value divisor lower).residue then 1 else 0) := by
  rw [loop]
  split
  · rename_i active
    split
    · rename_i divisible
      have first := SEAAtkinDivisorInvariant.first_division divisor value lower
        (running_domain csharp value divisor lower active).1 (Nat.dvd_of_mod_eq_zero divisible)
      have later := loop_length csharp
        (SEAAtkinDivisorStrip.compute divisor value lower (running_domain csharp value divisor lower active).1).residue
        (divisor+1) (by omega)
      dsimp only
      simp only [List.length_cons]
      omega
    · exact loop_length csharp value (divisor+1) (by omega)
  · dsimp only
    split_ifs <;> simp
termination_by value+2-divisor
decreasing_by
  all_goals have active : running csharp value divisor := by assumption
  · exact step_decrease csharp value divisor _ lower active
      (SEAAtkinDivisorStrip.basic divisor value lower (running_domain csharp value divisor lower active).1).1
  · exact step_decrease csharp value divisor value lower active (Nat.le_refl _)

theorem loop_factor_bound (csharp : Bool) (value divisor : Nat) (lower : 2≤divisor) :
    ∀ q∈(loop csharp value divisor lower).factors,q≤value := by
  rw [loop]
  split
  · rename_i active
    split
    · rename_i divisible
      have domain := running_domain csharp value divisor lower active
      have stripped := SEAAtkinDivisorStrip.basic divisor value lower domain.1
      have later := loop_factor_bound csharp
        (SEAAtkinDivisorStrip.compute divisor value lower (running_domain csharp value divisor lower active).1).residue
        (divisor+1) (by omega)
      intro q member
      rcases List.mem_cons.mp member with same | tail
      · omega
      · exact (later q tail).trans stripped.1
    · exact loop_factor_bound csharp value (divisor+1) (by omega)
  · dsimp only
    intro q member
    split_ifs at member with large
    · have same := List.mem_singleton.mp member
      omega
    · cases member
termination_by value+2-divisor
decreasing_by
  all_goals have active : running csharp value divisor := by assumption
  · exact step_decrease csharp value divisor _ lower active
      (SEAAtkinDivisorStrip.basic divisor value lower (running_domain csharp value divisor lower active).1).1
  · exact step_decrease csharp value divisor value lower active (Nat.le_refl _)

theorem division_potential (csharp : Bool) (value : Nat) :
    (compute csharp value).divisions+(compute csharp value).residue.size≤value.size :=
  loop_division_potential csharp value 2 (Nat.le_refl _)

theorem division_bound (csharp : Bool) (value : Nat) : (compute csharp value).divisions≤value.size-1 := by
  have potential := division_potential csharp value
  by_cases positive : 0<value
  · have residue := Nat.size_pos.mpr ((loop_domain csharp value 2 (Nat.le_refl _)).2 positive)
    change 0<(compute csharp value).residue.size at residue
    omega
  · have zero : value=0 := by omega
    subst value
    simp only [Nat.size_zero] at potential ⊢
    omega

theorem rounds_bound (csharp : Bool) (value : Nat) : (compute csharp value).rounds≤Nat.sqrt value-1 := by
  have bound := loop_rounds csharp value 2 (Nat.le_refl _)
  change (compute csharp value).rounds≤Nat.sqrt value+1-2 at bound
  omega

theorem output_bound (csharp : Bool) (value : Nat) : (compute csharp value).factors.length≤value.size-1 := by
  have length := loop_length csharp value 2 (Nat.le_refl _)
  change (compute csharp value).factors.length≤(compute csharp value).divisions+
    (if 1<(compute csharp value).residue then 1 else 0) at length
  have potential := division_potential csharp value
  by_cases positive : 0<value
  · have residue := (loop_domain csharp value 2 (Nat.le_refl _)).2 positive
    change 0<(compute csharp value).residue at residue
    by_cases large : 1<(compute csharp value).residue
    · have bits := Nat.size_le_size (by omega : 2≤(compute csharp value).residue)
      have two : (2 : Nat).size=2 := by decide
      rw [two] at bits
      rw [ite_eq_left large] at length
      omega
    · rw [ite_eq_right large] at length
      have bits := Nat.size_pos.mpr residue
      omega
  · have zero : value=0 := by omega
    subst value
    rw [zero_exact]
    simp

theorem factor_bound (csharp : Bool) (value q : Nat) (member : q∈(compute csharp value).factors) : q≤value :=
  loop_factor_bound csharp value 2 (Nat.le_refl _) q member

theorem factor_bits (csharp : Bool) (value q : Nat) (member : q∈(compute csharp value).factors) : q.size≤value.size :=
  Nat.size_le_size (factor_bound csharp value q member)

end Cryptopals.SEAAtkinDivisorCounts
