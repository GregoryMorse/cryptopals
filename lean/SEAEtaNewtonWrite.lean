import SEAEtaNewtonSum

set_option autoImplicit false

/-! The literal unnormalized `total[k+shift] += value` row. Each emitted
cell is visited once, in ascending source order. Native index arithmetic,
the final failed loop test and zero-valued additions are all paid. -/
namespace Cryptopals.SEAEtaNewtonWrite

open SchoofCrtStepWork

def rowValue (values : List Int) (base index : Nat) : Int :=
  if base ≤ index then values.getD (index-base) 0 else 0

def update (incoming : Nat→Int) (position : Nat) (value : Int) : Nat→Int :=
  fun n => if n=position then incoming n+value else incoming n

def controls (shift index length : Nat) : Nat :=
  charge index shift+charge index 1+charge index length+8

def controlBudget (precision : Nat) : Nat := 3*(2*(precision.size+1)+1)^2+8

def finalBudget (precision : Nat) : Nat := (2*(precision.size+1)+1)^2+1

structure Report where
  state : Nat→Int
  work : Nat
  writes : Nat

def run (shift length : Nat) : List Int → Nat → (Nat→Int) → Report
  | [], index, incoming => ⟨incoming,charge index length+1,0⟩
  | value::rest, index, incoming =>
      let later := run shift length rest (index+1) (update incoming (shift+index) value)
      ⟨later.state,charge (incoming (shift+index)) value+6+controls shift index length+later.work,later.writes+1⟩

def budget (precision bits count : Nat) : Nat :=
  count*(SEAEtaNewtonSum.stepBudget bits+controlBudget precision)+finalBudget precision

theorem row_value_before (values : List Int) (base index : Nat) (before : index < base) :
    rowValue values base index=0 := by simp only [rowValue,show ¬base ≤ index by omega,↓reduceIte]

theorem row_value_cons (value : Int) (rest : List Int) (base index : Nat) :
    rowValue (value::rest) base index=if index=base then value else rowValue rest (base+1) index := by
  by_cases equal : index=base
  · subst index; simp [rowValue]
  · by_cases before : index < base
    · rw [row_value_before _ _ _ before,row_value_before _ _ _ (by omega)]
      simp only [equal,↓reduceIte]
    · have bound : base ≤ index := by omega
      have later : base+1 ≤ index := by omega
      have difference : index-base=(index-(base+1))+1 := by omega
      simp only [rowValue,bound,later,↓reduceIte,equal,difference,List.getD_cons_succ]

theorem row_value_bounds (values : List Int) (base index bits : Nat)
    (bounded : SEASeriesReductionWork.Bounded values bits) :
    (rowValue values base index).natAbs.size ≤ bits := by
  dsimp only [rowValue]
  split
  · exact SEASeriesReductionWork.getD_bits values bits _ bounded
  · simp

theorem native_index_bits (index precision : Nat) (inside : index ≤ precision) :
    (index : Int).natAbs.size ≤ precision.size+1 := by
  simp only [Int.natAbs_natCast]
  have := Nat.size_le_size inside
  omega

theorem control_cost (shift index length precision : Nat)
    (hs : shift ≤ precision) (hi : index ≤ precision) (hl : length ≤ precision) :
    controls shift index length ≤ controlBudget precision := by
  have a := charge_bound index shift (precision.size+1) (native_index_bits index precision hi) (native_index_bits shift precision hs)
  have b := charge_bound index 1 (precision.size+1) (native_index_bits index precision hi) (by simp)
  have c := charge_bound index length (precision.size+1) (native_index_bits index precision hi) (native_index_bits length precision hl)
  dsimp only [controls,controlBudget]
  omega

theorem final_cost (index length precision : Nat) (hi : index ≤ precision) (hl : length ≤ precision) :
    charge index length+1 ≤ finalBudget precision := by
  have priced := charge_bound index length (precision.size+1) (native_index_bits index precision hi) (native_index_bits length precision hl)
  dsimp only [finalBudget]
  omega

theorem remaining_mass_update (value : Int) (rest : List Int) (base : Nat)
    (incoming : Nat→Int) (tailMass : Nat→Nat) (n : Nat) :
    (update incoming base value n).natAbs+(rowValue rest (base+1) n).natAbs+tailMass n ≤
      (incoming n).natAbs+(rowValue (value::rest) base n).natAbs+tailMass n := by
  rw [row_value_cons]
  by_cases equal : n=base
  · subst n
    have zero := row_value_before rest (base+1) base (by omega)
    have triangle := Int.natAbs_add_le (incoming base) value
    simp only [update,↓reduceIte,zero,Int.natAbs_zero,Nat.add_zero]
    omega
  · simp only [update,equal,↓reduceIte,le_refl]

theorem post_mass (values : List Int) (shift length index : Nat) (incoming : Nat→Int) (tailMass : Nat→Nat) (n : Nat) :
    ((run shift length values index incoming).state n).natAbs+tailMass n ≤
      (incoming n).natAbs+(rowValue values (shift+index) n).natAbs+tailMass n := by
  induction values generalizing index incoming with
  | nil => simp only [run,rowValue,List.getD_nil]; split <;> simp
  | cons value rest ih =>
      have later := ih (index+1) (update incoming (shift+index) value)
      have advance := remaining_mass_update value rest (shift+index) incoming tailMass n
      have next : shift+(index+1)=shift+index+1 := by omega
      rw [next] at later
      exact later.trans advance

theorem writes_exact (values : List Int) (shift length index : Nat) (incoming : Nat→Int) :
    (run shift length values index incoming).writes=values.length := by
  induction values generalizing index incoming with
  | nil => rfl
  | cons value rest ih => simp only [run,List.length_cons,ih]

theorem source_state (values : List Int) (shift length index : Nat) (incoming : Nat→Int) (n : Nat) :
    (run shift length values index incoming).state n=incoming n+rowValue values (shift+index) n := by
  induction values generalizing index incoming with
  | nil => simp only [run,rowValue,List.getD_nil]; split <;> simp
  | cons value rest ih =>
      change (run shift length rest (index+1) (update incoming (shift+index) value)).state n=_
      rw [ih,row_value_cons]
      have next : shift+(index+1)=shift+index+1 := by omega
      rw [next]
      by_cases equal : n=shift+index
      · subst n
        have zero := row_value_before rest (shift+index+1) (shift+index) (by omega)
        simp only [update,↓reduceIte,zero,add_zero]
      · simp only [update,equal,↓reduceIte]

theorem complete_cost (values : List Int) (shift length index precision bits : Nat)
    (incoming : Nat→Int) (tailMass : Nat→Nat)
    (fits : index+values.length ≤ length) (inside : shift+length ≤ precision)
    (envelope : ∀ n,(incoming n).natAbs+(rowValue values (shift+index) n).natAbs+tailMass n < 2^bits) :
    (run shift length values index incoming).work ≤ budget precision bits values.length := by
  induction values generalizing index incoming with
  | nil =>
      simpa only [run,budget,List.length_nil,Nat.zero_mul,Nat.zero_add] using
        final_cost index length precision (by simp only [List.length_nil] at fits; omega) (by omega)
  | cons value rest ih =>
      have here := envelope (shift+index)
      rw [row_value_cons] at here
      simp only [↓reduceIte] at here
      have current : (incoming (shift+index)).natAbs.size ≤ bits := Nat.size_le.mpr (by omega)
      have first : value.natAbs.size ≤ bits := Nat.size_le.mpr (by omega)
      have added := charge_bound (incoming (shift+index)) value bits current first
      have controlled := control_cost shift index length precision (by omega)
        (by simp only [List.length_cons] at fits; omega) (by omega)
      have advanced : ∀ n,(update incoming (shift+index) value n).natAbs+
          (rowValue rest (shift+(index+1)) n).natAbs+tailMass n < 2^bits := by
        intro n
        have bound := remaining_mass_update value rest (shift+index) incoming tailMass n
        have next : shift+(index+1)=shift+index+1 := by omega
        rw [next]
        exact bound.trans_lt (envelope n)
      have later := ih (index+1) (update incoming (shift+index) value)
        (by simp only [List.length_cons] at fits; omega) advanced
      simp only [run,budget,List.length_cons,Nat.add_mul,Nat.one_mul,SEAEtaNewtonSum.stepBudget] at *
      omega

end Cryptopals.SEAEtaNewtonWrite
