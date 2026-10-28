import SEASeriesReductionWork

set_option autoImplicit false

/-! Newton adds every emitted product cell, including zero. This literal
left-to-right addition model preserves all raw prefixes and their costs.
The mass envelope depends only on the supplied terms, never a computed sum. -/
namespace Cryptopals.SEAEtaNewtonSum

open SchoofCrtStepWork SEASeriesReductionWork

def mass : List Int → Nat
  | [] => 0
  | value::rest => value.natAbs+mass rest

structure Report where
  value : Int
  work : Nat
  additions : Nat

def run : List Int → Int → Report
  | [], incoming => ⟨incoming,1,0⟩
  | value::rest, incoming =>
      let later := run rest (incoming+value)
      ⟨later.value,charge incoming value+6+later.work,later.additions+1⟩

def stepBudget (bits : Nat) : Nat := (2*bits+1)^2+6

theorem mass_append (left right : List Int) : mass (left++right)=mass left+mass right := by
  induction left with
  | nil => simp only [List.nil_append,mass,Nat.zero_add]
  | cons value rest ih => simp only [List.cons_append,mass,ih,Nat.add_assoc]

theorem sum_mass (values : List Int) : values.sum.natAbs ≤ mass values := by
  induction values with
  | nil => simp [mass]
  | cons value rest ih =>
      have triangle := Int.natAbs_add_le value rest.sum
      simp only [List.sum_cons,mass]
      omega

theorem value_erasure (values : List Int) (incoming : Int) :
    (run values incoming).value=incoming+values.sum := by
  induction values generalizing incoming with
  | nil => simp [run]
  | cons value rest ih => simpa only [run,List.sum_cons,Int.add_assoc] using ih (incoming+value)

theorem additions_exact (values : List Int) (incoming : Int) :
    (run values incoming).additions=values.length := by
  induction values generalizing incoming with
  | nil => rfl
  | cons value rest ih => simp only [run,List.length_cons,ih]

theorem result_mass (values : List Int) (incoming : Int) :
    (run values incoming).value.natAbs ≤ incoming.natAbs+mass values := by
  rw [value_erasure]
  exact (Int.natAbs_add_le _ _).trans (Nat.add_le_add_left (sum_mass values) _)

theorem prefix_mass (before after : List Int) (incoming : Int) :
    (run before incoming).value.natAbs+mass after ≤ incoming.natAbs+mass (before++after) := by
  have bound := result_mass before incoming
  rw [mass_append]
  omega

theorem prefix_bits (before after : List Int) (incoming : Int) (bits : Nat)
    (envelope : incoming.natAbs+mass (before++after) < 2^bits) :
    (run before incoming).value.natAbs.size ≤ bits :=
  Nat.size_le.mpr (lt_of_le_of_lt ((Nat.le_add_right _ _).trans (prefix_mass before after incoming)) envelope)

theorem uniform_mass (values : List Int) (bits : Nat) (bounded : Bounded values bits) :
    mass values ≤ values.length*2^bits := by
  induction values with
  | nil => simp [mass]
  | cons value rest ih =>
      have first := Nat.size_le.mp (bounded value List.mem_cons_self)
      have tail := ih (fun x member => bounded x (List.mem_cons_of_mem value member))
      simp only [mass,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem uniform_envelope (values : List Int) (bits capacity : Nat)
    (fits : values.length ≤ capacity) (bounded : Bounded values bits) :
    mass values < 2^(bits+capacity.size) := by
  have bound := uniform_mass values bits bounded
  have cap : capacity < 2^capacity.size := Nat.size_le.mp (Nat.le_refl _)
  rw [pow_add]
  exact bound.trans_lt (lt_of_le_of_lt (Nat.mul_le_mul_right _ fits)
    (by simpa only [Nat.mul_comm] using Nat.mul_lt_mul_of_pos_left cap (Nat.two_pow_pos bits)))

theorem complete_cost (values : List Int) (incoming : Int) (bits : Nat)
    (envelope : incoming.natAbs+mass values < 2^bits) :
    (run values incoming).work ≤ values.length*stepBudget bits+1 := by
  induction values generalizing incoming with
  | nil => simp only [run,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons value rest ih =>
      have first : value.natAbs.size ≤ bits := Nat.size_le.mpr (by simp only [mass] at envelope; omega)
      have current : incoming.natAbs.size ≤ bits := Nat.size_le.mpr (by simp only [mass] at envelope; omega)
      have add := charge_bound incoming value bits current first
      have triangle := Int.natAbs_add_le incoming value
      have later := ih (incoming+value) (by simp only [mass] at envelope; omega)
      simp only [run,List.length_cons,Nat.add_mul,Nat.one_mul,stepBudget] at *
      omega

theorem source_order_append (before after : List Int) (incoming : Int) :
    (run (before++after) incoming).value=(run after (run before incoming).value).value ∧
      (run (before++after) incoming).work+1=(run before incoming).work+(run after (run before incoming).value).work := by
  induction before generalizing incoming with
  | nil => simp only [List.nil_append,run,Nat.add_comm,true_and]
  | cons value rest ih =>
      obtain ⟨values,costs⟩ := ih (incoming+value)
      simp only [List.cons_append,run]
      exact ⟨values,by omega⟩

theorem zero_is_added (rest : List Int) (incoming : Int) :
    (run (0::rest) incoming).work=charge incoming 0+6+(run rest incoming).work ∧
      (run (0::rest) incoming).additions=(run rest incoming).additions+1 := by
  simp only [run,add_zero,and_self]

end Cryptopals.SEAEtaNewtonSum
