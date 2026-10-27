import SEAEtaWeightedWork
import SEASeriesSequentialWork

set_option autoImplicit false

/-! Actual retained ordinary/reciprocal loop and all weighted rows.
The state recurrence shares the preceding arrays, rather than rerunning
binary powers. Its exact work erases to two sequential-power reports and
the reached row reports, including every outer guard and increment. -/
namespace Cryptopals.SEAEtaPowerSumsLoop

open SEASeriesReductionWork SEASeriesPowerSchedule

def first (context : Context) (base : List Int) (ell precision stage : Nat) : SEASeriesSequentialWork.Report :=
  SEASeriesSequentialWork.compute context base (ell*precision) stage
def second (context : Context) (base : List Int) (precision stage : Nat) : SEASeriesSequentialWork.Report :=
  SEASeriesSequentialWork.compute context base precision stage
def row (context : Context) (unit reciprocal : List Int) (ell s v precision stage : Nat) : SEAEtaWeightedWork.Report :=
  SEAEtaWeightedWork.compute context ell s v stage precision (first context unit ell precision stage).values
    (second context reciprocal precision stage).values
def firstBits (context : Context) (ell precision inputBits stage : Nat) : Nat :=
  SEASeriesSequentialWork.bits context (ell*precision) inputBits stage
def secondBits (context : Context) (precision inputBits stage : Nat) : Nat :=
  SEASeriesSequentialWork.bits context precision inputBits stage
def rowBits (context : Context) (ell s precision unitBits reciprocalBits stage : Nat) : Nat :=
  outputBits context (SEAEtaWeightedBounds.rawBits context ell s stage
    (firstBits context ell precision unitBits stage) (secondBits context precision reciprocalBits stage))

def zeroRow (ell precision : Nat) : List Int := (ell+1 : Nat)::List.replicate (precision-1) 0
def outerCost (ell stage : Nat) : Nat :=
  SchoofCrtStepWork.charge stage (ell+1 : Nat)+SchoofCrtStepWork.charge stage 1+
    SchoofCrtStepWork.charge ell 1+6
def rows (context : Context) (unit reciprocal : List Int) (ell s v precision stages : Nat) : List (List Int) :=
  zeroRow ell precision::(List.range stages).map (fun i => (row context unit reciprocal ell s v precision (i+1)).values)

structure State where
  first : List Int
  second : List Int
  rows : List (List Int)
  work : Nat

def run (context : Context) (unit reciprocal : List Int) (ell s v precision : Nat) : Nat → State
  | 0 => ⟨SEASeriesPowerWork.one (ell*precision),SEASeriesPowerWork.one precision,[zeroRow ell precision],ell*precision+2*precision+12⟩
  | i+1 =>
      let previous := run context unit reciprocal ell s v precision i
      let ordinary := SEASeriesMultiplyWork.multiply context previous.first unit (ell*precision)
      let exceptional := SEASeriesMultiplyWork.multiply context previous.second reciprocal precision
      let made := SEAEtaWeightedWork.compute context ell s v (i+1) precision ordinary.values exceptional.values
      ⟨ordinary.values,exceptional.values,previous.rows++[made.values],
        previous.work+ordinary.work+exceptional.work+made.work+outerCost ell (i+1)+6⟩

theorem first_state (context : Context) (unit reciprocal : List Int) (ell s v precision stages : Nat) :
    (run context unit reciprocal ell s v precision stages).first=(first context unit ell precision stages).values := by
  induction stages with
  | zero => rfl
  | succ i ih => simp only [run,first,SEASeriesSequentialWork.compute] at *; rw [ih]

theorem second_state (context : Context) (unit reciprocal : List Int) (ell s v precision stages : Nat) :
    (run context unit reciprocal ell s v precision stages).second=(second context reciprocal precision stages).values := by
  induction stages with
  | zero => rfl
  | succ i ih => simp only [run,second,SEASeriesSequentialWork.compute] at *; rw [ih]

theorem rows_state (context : Context) (unit reciprocal : List Int) (ell s v precision stages : Nat) :
    (run context unit reciprocal ell s v precision stages).rows=rows context unit reciprocal ell s v precision stages := by
  induction stages with
  | zero => rfl
  | succ i ih =>
      rw [run]
      dsimp only
      rw [first_state,second_state,ih]
      simp only [rows,List.range_succ,List.map_append,List.map_singleton,List.cons_append,row,first,second,SEASeriesSequentialWork.compute]

theorem rows_length (context : Context) (unit reciprocal : List Int) (ell s v precision stages : Nat) :
    (run context unit reciprocal ell s v precision stages).rows.length=stages+1 := by
  rw [rows_state]
  simp only [rows,List.length_cons,List.length_map,List.length_range]

theorem first_length (context : Context) (unit reciprocal : List Int) (ell s v precision stages : Nat)
    (he : 0<ell) (hp : 0<precision) : (run context unit reciprocal ell s v precision stages).first.length=ell*precision := by
  rw [first_state]
  exact SEASeriesSequentialWork.output_length context unit _ stages (Nat.mul_pos he hp)

theorem second_length (context : Context) (unit reciprocal : List Int) (ell s v precision stages : Nat)
    (hp : 0<precision) : (run context unit reciprocal ell s v precision stages).second.length=precision := by
  rw [second_state]
  exact SEASeriesSequentialWork.output_length context reciprocal _ stages hp

theorem row_bounds (context : Context) (unit reciprocal : List Int) (ell s v precision unitBits reciprocalBits stage : Nat)
    (hu : Bounded unit unitBits) (hr : Bounded reciprocal reciprocalBits) :
    Bounded (row context unit reciprocal ell s v precision stage).values (rowBits context ell s precision unitBits reciprocalBits stage) :=
  SEAEtaWeightedWork.output_bounds context _ _ _ _ _ _ _ _ _
    (SEASeriesSequentialWork.output_bounds context unit (ell*precision) unitBits stage hu)
    (SEASeriesSequentialWork.output_bounds context reciprocal precision reciprocalBits stage hr)

theorem row_cost (context : Context) (unit reciprocal : List Int) (ell s v precision unitBits reciprocalBits stage : Nat)
    (positive : 0<ell) (hu : Bounded unit unitBits) (hr : Bounded reciprocal reciprocalBits) :
    (row context unit reciprocal ell s v precision stage).work≤SEAEtaWeightedWork.budget context ell s v stage precision
      (firstBits context ell precision unitBits stage) (secondBits context precision reciprocalBits stage) :=
  SEAEtaWeightedWork.complete_cost context _ _ _ _ _ _ _ _ _ positive
    (SEASeriesSequentialWork.output_bounds context unit (ell*precision) unitBits stage hu)
    (SEASeriesSequentialWork.output_bounds context reciprocal precision reciprocalBits stage hr)

theorem work_erasure (context : Context) (unit reciprocal : List Int) (ell s v precision stages : Nat) :
    (run context unit reciprocal ell s v precision stages).work=
      (first context unit ell precision stages).work+(second context reciprocal precision stages).work+precision+4+
      ∑ i∈Finset.range stages,((row context unit reciprocal ell s v precision (i+1)).work+outerCost ell (i+1)) := by
  induction stages with
  | zero => simp only [run,first,second,SEASeriesSequentialWork.compute,Finset.range_zero,Finset.sum_empty]; omega
  | succ i ih =>
      rw [run]
      dsimp only
      rw [first_state,second_state,ih,Finset.sum_range_succ]
      dsimp only [first,second,SEASeriesSequentialWork.compute,row]
      omega

def budget (context : Context) (ell s v precision unitBits reciprocalBits stages : Nat) : Nat :=
  SEASeriesSequentialWork.budget context (ell*precision) unitBits stages+
    SEASeriesSequentialWork.budget context precision reciprocalBits stages+precision+4+
    ∑ i∈Finset.range stages,(SEAEtaWeightedWork.budget context ell s v (i+1) precision
      (firstBits context ell precision unitBits (i+1)) (secondBits context precision reciprocalBits (i+1))+outerCost ell (i+1))

theorem complete_cost (context : Context) (unit reciprocal : List Int) (ell s v precision unitBits reciprocalBits stages : Nat)
    (positive : 0<ell) (hu : Bounded unit unitBits) (hr : Bounded reciprocal reciprocalBits) :
    (run context unit reciprocal ell s v precision stages).work≤budget context ell s v precision unitBits reciprocalBits stages := by
  have a := SEASeriesSequentialWork.complete_cost context unit (ell*precision) unitBits stages hu
  have b := SEASeriesSequentialWork.complete_cost context reciprocal precision reciprocalBits stages hr
  have summed := Finset.sum_le_sum (fun i (_ : i∈Finset.range stages) => Nat.add_le_add_right
    (row_cost context unit reciprocal ell s v precision unitBits reciprocalBits (i+1) positive hu hr) (outerCost ell (i+1)))
  rw [work_erasure]
  dsimp only [budget,first,second] at *
  omega

theorem every_row_length (context : Context) (unit reciprocal : List Int) (ell s v precision stages : Nat) (positive : 0<precision) :
    ∀ values∈(run context unit reciprocal ell s v precision stages).rows,values.length=precision := by
  rw [rows_state]
  intro values member
  simp only [rows,List.mem_cons,List.mem_map] at member
  rcases member with rfl|⟨i,_,rfl⟩
  · simp only [zeroRow,List.length_cons,List.length_replicate]; omega
  · exact SEAEtaWeightedWork.output_length context _ _ _ _ _ _ _

end Cryptopals.SEAEtaPowerSumsLoop
