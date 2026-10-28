import SEAEtaJUnitWork

set_option autoImplicit false

/-! The j basis is built by separate binary powers for every degree,
including zero.  It is not a retained sequential-power cache.  All heights,
binary-loop counts and the complete setup cost use original parameters. -/
namespace Cryptopals.SEAEtaJBasisWork

open SEASeriesReductionWork SEASeriesPowerSchedule

def entry (context : Context) (precision degree : Nat) : SEASeriesPowerWork.Report :=
  SEASeriesPowerWork.compute context (SEAEtaJUnitWork.compute context precision).values precision degree

def seedBits (context : Context) (precision : Nat) : Nat :=
  seedHeight context (SEAEtaJUnitWork.outputBits context precision)

def bits (context : Context) (precision degree : Nat) : Nat :=
  height context precision (seedBits context precision) degree.size

def commonBits (context : Context) (precision maxDegree : Nat) : Nat :=
  match context.modulus with
  | none => max (seedBits context precision) (2*maxDegree*(seedBits context precision+precision.size))
  | some _ => seedBits context precision

def degreeControls (degree maxDegree : Nat) : Nat :=
  SchoofCrtStepWork.charge degree 1+SchoofCrtStepWork.charge degree (maxDegree+1 : Nat)+4

def rows (context : Context) (precision maxDegree : Nat) : List (List Int) :=
  List.ofFn (fun d : Fin (maxDegree+1) => (entry context precision d).values)

structure Report where
  rows : List (List Int)
  work : Nat
  rounds : Nat
  updates : Nat
  squares : Nat

def compute (context : Context) (precision maxDegree : Nat) : Report :=
  ⟨rows context precision maxDegree,
    (SEAEtaJUnitWork.compute context precision).work+maxDegree+8+
      (∑ d∈Finset.range (maxDegree+1),((entry context precision d).work+degreeControls d maxDegree))+
      SchoofCrtStepWork.charge (maxDegree+1 : Nat) (maxDegree+1 : Nat)+1,
    ∑ d∈Finset.range (maxDegree+1),(entry context precision d).rounds,
    ∑ d∈Finset.range (maxDegree+1),(entry context precision d).updates,
    ∑ d∈Finset.range (maxDegree+1),(entry context precision d).squares⟩

def budget (context : Context) (precision maxDegree : Nat) : Nat :=
  SEAEtaJUnitWork.budget context precision+maxDegree+8+
    (∑ d∈Finset.range (maxDegree+1),(SEASeriesPowerWork.entryBudget context precision d
      (SEAEtaJUnitWork.outputBits context precision)+degreeControls d maxDegree))+
    SchoofCrtStepWork.charge (maxDegree+1 : Nat) (maxDegree+1 : Nat)+1

theorem entry_length (context : Context) (precision degree : Nat) (positive : 0<precision) :
    (entry context precision degree).values.length=precision :=
  SEASeriesPowerWork.output_length context _ precision degree positive

theorem entry_bounds (context : Context) (precision degree : Nat) (positive : 0<precision) :
    Bounded (entry context precision degree).values (bits context precision degree) :=
  SEASeriesPowerWork.output_bounds context _ precision degree _ (SEAEtaJUnitWork.output_bounds context precision positive)

theorem entry_one (context : Context) (precision degree : Nat) (positive : 0<precision) :
    (entry context precision degree).values.getD 0 0=1 :=
  SEASeriesUnitConstants.power_one context _ precision degree positive (SEAEtaJUnitWork.output_one context precision positive)

theorem zero_entry (context : Context) (precision : Nat) :
    (entry context precision 0).values=SEASeriesPowerWork.one precision := by
  simp only [entry,SEASeriesPowerWork.compute,SEASeriesPowerWork.run]

theorem integer_linear_height (context : Context) (precision degree : Nat) (positive : 0<degree) :
    bits context precision degree ≤ 2*degree*(seedBits context precision+precision.size) :=
  integer_height_linear context precision (seedBits context precision) degree
    (seed_bounds context _).2.2 positive

theorem modular_height (context : Context) (precision degree p : Nat) (mode : context.modulus=some p) :
    bits context precision degree=seedBits context precision := by
  have field : p.size ≤ seedBits context precision := by
    simpa only [seedBits,modulusBits,mode,Option.map_some,Option.getD_some] using (seed_bounds context (SEAEtaJUnitWork.outputBits context precision)).2.2
  exact SEASeriesPowerSchedule.modular_height context precision _ _ p mode field

theorem common_covers (context : Context) (precision degree maxDegree : Nat) (reached : degree ≤ maxDegree) :
    bits context precision degree ≤ commonBits context precision maxDegree := by
  cases mode : context.modulus with
  | none =>
      by_cases zero : degree=0
      · simp only [bits,zero,Nat.size_zero,height,commonBits,mode]
        exact Nat.le_max_left _ _
      · have linear := integer_linear_height context precision degree (by omega)
        have scaled := Nat.mul_le_mul_right (seedBits context precision+precision.size) (Nat.mul_le_mul_left 2 reached)
        exact (linear.trans scaled).trans (by simpa only [commonBits,mode] using Nat.le_max_right (seedBits context precision) (2*maxDegree*(seedBits context precision+precision.size)))
  | some p => simp only [commonBits,mode,modular_height context precision degree p mode,le_refl]

theorem row_count (context : Context) (precision maxDegree : Nat) :
    (compute context precision maxDegree).rows.length=maxDegree+1 := List.length_ofFn

theorem row_entry (context : Context) (precision maxDegree degree : Nat) (reached : degree ≤ maxDegree) :
    (compute context precision maxDegree).rows.getD degree []=(entry context precision degree).values := by
  rw [List.getD_eq_getElem _ _ (by rw [row_count]; omega)]
  exact List.getElem_ofFn _

theorem every_row_length (context : Context) (precision maxDegree : Nat) (positive : 0<precision) :
    ∀ row∈(compute context precision maxDegree).rows,row.length=precision := by
  intro row member
  obtain ⟨d,rfl⟩ := List.mem_ofFn.mp member
  exact entry_length context precision d positive

theorem every_row_bounds (context : Context) (precision maxDegree : Nat) (positive : 0<precision) :
    ∀ row∈(compute context precision maxDegree).rows,Bounded row (commonBits context precision maxDegree) := by
  intro row member
  obtain ⟨d,rfl⟩ := List.mem_ofFn.mp member
  exact bounded_mono _ _ _ (entry_bounds context precision d positive) (common_covers context precision d maxDegree (by omega))

theorem every_row_one (context : Context) (precision maxDegree : Nat) (positive : 0<precision) :
    ∀ row∈(compute context precision maxDegree).rows,row.getD 0 0=1 := by
  intro row member
  obtain ⟨d,rfl⟩ := List.mem_ofFn.mp member
  exact entry_one context precision d positive

theorem rounds_exact (context : Context) (precision maxDegree : Nat) :
    (compute context precision maxDegree).rounds=∑ d∈Finset.range (maxDegree+1),d.size := by
  dsimp only [compute]
  apply Finset.sum_congr rfl
  intro d _
  exact SEASeriesPowerWork.entry_rounds context _ precision d

theorem squares_exact (context : Context) (precision maxDegree : Nat) :
    (compute context precision maxDegree).squares=∑ d∈Finset.range (maxDegree+1),(d.size-1) := by
  dsimp only [compute]
  apply Finset.sum_congr rfl
  intro d _
  exact SEASeriesPowerWork.entry_squares context _ precision d

theorem updates_bound (context : Context) (precision maxDegree : Nat) :
    (compute context precision maxDegree).updates ≤ ∑ d∈Finset.range (maxDegree+1),d.size := by
  dsimp only [compute]
  apply Finset.sum_le_sum
  intro d _
  exact SEASeriesPowerWork.entry_updates_bound context _ precision d

theorem complete_cost (context : Context) (precision maxDegree : Nat) (positive : 0<precision) :
    (compute context precision maxDegree).work ≤ budget context precision maxDegree := by
  have seed := SEAEtaJUnitWork.complete_cost context precision positive
  have summed := Finset.sum_le_sum (s := Finset.range (maxDegree+1)) (fun d _ =>
    Nat.add_le_add_right (SEASeriesPowerWork.complete_cost context _ precision d _
      (SEAEtaJUnitWork.output_bounds context precision positive)) (degreeControls d maxDegree))
  dsimp only [compute,budget,entry] at *
  omega

end Cryptopals.SEAEtaJBasisWork
