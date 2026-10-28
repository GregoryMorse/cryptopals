import SEAEtaExtractionLoop

set_option autoImplicit false

/-! Every reached residual and saved coefficient is bounded from the
incoming row and basis.  Integer growth is once per degree.  Modular
residuals become canonical after shift zero, while its saved pivot stays
raw; later pivots are canonical. -/
namespace Cryptopals.SEAEtaExtractionBounds

open SEASeriesReductionWork SEAEtaExtractionLoop

def bits (context : Context) (inputBits basisBits steps : Nat) : Nat :=
  match context.modulus with
  | none => inputBits+steps*(basisBits+1)
  | some p => max inputBits p.size

def InputsBounded (target : Nat→Int) (basis : Nat→Nat→Int) (precision weight inputBits basisBits : Nat) : Prop :=
  (∀ n<precision,(target n).natAbs.size ≤ inputBits) ∧
    ∀ degree ≤ weight,∀ n<precision,(basis degree n).natAbs.size ≤ basisBits

theorem initial_bits (context : Context) (inputBits basisBits : Nat) : inputBits ≤ bits context inputBits basisBits 0 := by
  cases mode : context.modulus <;> simp only [bits,mode,Nat.zero_mul,Nat.add_zero] <;> omega

theorem bits_mono (context : Context) (inputBits basisBits before after : Nat) (order : before ≤ after) :
    bits context inputBits basisBits before ≤ bits context inputBits basisBits after := by
  cases mode : context.modulus with
  | none => simpa only [bits,mode] using Nat.add_le_add_left (Nat.mul_le_mul_right (basisBits+1) order) inputBits
  | some p => simp only [bits,mode,le_refl]

theorem next_bits (context : Context) (inputBits basisBits steps : Nat) :
    max (bits context inputBits basisBits steps)
      (outputBits context (bits context inputBits basisBits steps+basisBits+1)) ≤
        bits context inputBits basisBits (steps+1) := by
  cases mode : context.modulus <;>
    simp only [bits,outputBits,mode,Nat.add_mul,Nat.one_mul] <;> omega

theorem residual_bounds (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight inputBits basisBits steps : Nat) (enough : weight<precision)
    (reached : steps ≤ weight+1) (bounded : InputsBounded target basis precision weight inputBits basisBits) :
    ∀ n<precision,((run context target basis precision weight steps).residual n).natAbs.size ≤
      bits context inputBits basisBits steps := by
  induction steps with
  | zero => intro n inside; exact (bounded.1 n inside).trans (initial_bits context inputBits basisBits)
  | succ steps ih =>
      intro n inside
      have previous := ih (by omega)
      have shifted : steps<precision := by omega
      have made := SEAEtaExtractionPrefix.every_prefix_bits context
        (run context target basis precision weight steps).residual (basis (weight-steps)) steps (precision-steps)
        n (bits context inputBits basisBits steps) basisBits
        (previous steps shifted) (previous n inside)
        (bounded.2 (weight-steps) (Nat.sub_le _ _) (n-steps) (by omega))
      exact made.trans (next_bits context inputBits basisBits steps)

theorem coefficient_bounds (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight inputBits basisBits steps : Nat) (enough : weight<precision)
    (reached : steps ≤ weight+1) (bounded : InputsBounded target basis precision weight inputBits basisBits) :
    ∀ n,((run context target basis precision weight steps).coeff n).natAbs.size ≤
      bits context inputBits basisBits steps := by
  induction steps with
  | zero => intro n; simp only [run,Int.natAbs_zero,Nat.size_zero,Nat.zero_le]
  | succ steps ih =>
      intro n
      by_cases current : n=steps
      · subst n
        rw [new_pivot]
        exact (residual_bounds context target basis precision weight inputBits basisBits steps enough
          (by omega) bounded steps (by omega)).trans (bits_mono context inputBits basisBits steps (steps+1) (by omega))
      · rw [coeff_stable context target basis precision weight steps n current]
        exact (ih (by omega) n).trans (bits_mono context inputBits basisBits steps (steps+1) (by omega))

theorem residual_list_bounds (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight inputBits basisBits steps : Nat) (enough : weight<precision)
    (reached : steps ≤ weight+1) (bounded : InputsBounded target basis precision weight inputBits basisBits) :
    Bounded (residualValues (run context target basis precision weight steps) precision)
      (bits context inputBits basisBits steps) := by
  intro value member
  obtain ⟨n,rfl⟩ := List.mem_ofFn.mp member
  exact residual_bounds context target basis precision weight inputBits basisBits steps enough reached bounded n n.isLt

theorem row_bounds (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight inputBits basisBits steps : Nat) (enough : weight<precision)
    (reached : steps ≤ weight+1) (bounded : InputsBounded target basis precision weight inputBits basisBits) :
    Bounded (values (run context target basis precision weight steps) weight)
      (bits context inputBits basisBits steps) := by
  intro value member
  obtain ⟨d,rfl⟩ := List.mem_ofFn.mp member
  exact coefficient_bounds context target basis precision weight inputBits basisBits steps enough reached bounded (weight-d)

theorem modular_residual_canonical (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight steps p : Nat) (_enough : weight<precision) (positive : 0<steps)
    (reached : steps ≤ weight+1) (mode : context.modulus=some p) :
    ∀ n<precision,0 ≤ (run context target basis precision weight steps).residual n ∧
      (run context target basis precision weight steps).residual n<(p : Int) := by
  induction steps with
  | zero => omega
  | succ steps ih =>
      intro n inside
      by_cases earlier : n<steps
      · change 0 ≤ (SEAEtaExtractionWork.compute context _ _ precision steps).residual n ∧
          (SEAEtaExtractionWork.compute context _ _ precision steps).residual n < (p : Int)
        simp only [SEAEtaExtractionWork.earlier_cells_unchanged context _ _ precision steps n earlier]
        exact ih (by omega) (by omega) n inside
      · change 0 ≤ SEAEtaExtractionPrefix.state context _ _ steps (precision-steps) n ∧
          SEAEtaExtractionPrefix.state context _ _ steps (precision-steps) n < (p : Int)
        simp only [SEAEtaExtractionPrefix.complete_cell context _ _ precision steps n inside (by omega)]
        exact canonical context _ p mode

theorem first_coefficient_raw (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight steps : Nat) (positive : 0<steps) :
    (run context target basis precision weight steps).coeff 0=target 0 := by
  induction steps with
  | zero => omega
  | succ steps ih =>
      by_cases initial : steps=0
      · subst steps
        rw [new_pivot,initial_residual]
      · rw [coeff_stable context target basis precision weight steps 0 (by omega)]
        exact ih (by omega)

theorem later_coefficients_canonical (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight steps p : Nat) (enough : weight<precision) (reached : steps ≤ weight+1)
    (mode : context.modulus=some p) :
    ∀ n,0<n → n<steps → 0 ≤ (run context target basis precision weight steps).coeff n ∧
      (run context target basis precision weight steps).coeff n<(p : Int) := by
  induction steps with
  | zero => intro n _ impossible; omega
  | succ steps ih =>
      intro n positive inside
      by_cases current : n=steps
      · subst n
        rw [new_pivot]
        exact modular_residual_canonical context target basis precision weight steps p enough positive (by omega) mode steps (by omega)
      · rw [coeff_stable context target basis precision weight steps n current]
        exact ih (by omega) n positive (by omega)

def budget (context : Context) (precision weight inputBits basisBits steps : Nat) : Nat :=
  ∑ k∈Finset.range steps,(SEAEtaExtractionWork.budget context precision k
    (bits context inputBits basisBits k) basisBits+controls weight k+bits context inputBits basisBits k+3)

theorem budget_next (context : Context) (precision weight inputBits basisBits steps : Nat) :
    budget context precision weight inputBits basisBits (steps+1)=
      budget context precision weight inputBits basisBits steps+
        SEAEtaExtractionWork.budget context precision steps (bits context inputBits basisBits steps) basisBits+
        controls weight steps+bits context inputBits basisBits steps+3 := by
  simp only [budget,Finset.sum_range_succ]
  omega

theorem complete_cost (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight inputBits basisBits steps : Nat) (enough : weight<precision)
    (reached : steps ≤ weight+1) (bounded : InputsBounded target basis precision weight inputBits basisBits) :
    (run context target basis precision weight steps).work ≤ budget context precision weight inputBits basisBits steps := by
  induction steps with
  | zero => simp only [run,budget,Finset.range_zero,Finset.sum_empty,le_refl]
  | succ steps ih =>
      have previous := residual_bounds context target basis precision weight inputBits basisBits steps enough (by omega) bounded
      have made := SEAEtaExtractionWork.complete_cost context
        (run context target basis precision weight steps).residual (basis (weight-steps)) precision steps
        (bits context inputBits basisBits steps) basisBits (by omega) previous
        (fun n inside => bounded.2 (weight-steps) (Nat.sub_le _ _) n (by omega))
      have pivot := previous steps (by omega)
      have before := ih (by omega)
      rw [budget_next]
      dsimp only [run]
      omega

end Cryptopals.SEAEtaExtractionBounds
