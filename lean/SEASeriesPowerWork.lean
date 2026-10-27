import SEASeriesPowerSchedule

set_option autoImplicit false

/-! Actual binary source loop with generated product reports. The budget
recurses only on known input heights, precision and exponent. No reached
coefficient bound or per-multiplication price is supplied as an oracle. -/
namespace Cryptopals.SEASeriesPowerWork

open SEASeriesReductionWork SEASeriesPowerSchedule

def controlCost (exponent : Nat) : Nat :=
  3*EuclideanWorkBound.divisionCharge exponent 2+exponent.size+12

def update (context : Context) (result base : List Int) (precision exponent : Nat) : SEASeriesMultiplyWork.Report :=
  if exponent%2=1 then SEASeriesMultiplyWork.multiply context result base precision else ⟨result,0⟩

def updateBudget (context : Context) (precision exponent bits : Nat) : Nat :=
  if exponent%2=1 then SEASeriesMultiplyWork.budget context bits bits precision else 0

structure Report where
  values : List Int
  work : Nat
  rounds : Nat
  updates : Nat
  squares : Nat

def run (context : Context) (precision : Nat) : Nat→List Int→List Int→Report
  | 0,result,_ => ⟨result,1,0,0,0⟩
  | n+1,result,base =>
      let first := update context result base precision (n+1)
      let half := (n+1)/2
      if half=0 then ⟨first.values,first.work+controlCost (n+1)+1,1,if (n+1)%2=1 then 1 else 0,0⟩ else
        let square := SEASeriesMultiplyWork.multiply context base base precision
        let later := run context precision half first.values square.values
        ⟨later.values,first.work+controlCost (n+1)+square.work+later.work+1,
          later.rounds+1,later.updates+(if (n+1)%2=1 then 1 else 0),later.squares+1⟩
termination_by n _ _ => n
decreasing_by omega

def budget (context : Context) (precision : Nat) : Nat→Nat→Nat
  | 0,_ => 1
  | n+1,bits =>
      updateBudget context precision (n+1) bits+controlCost (n+1)+
        if (n+1)/2=0 then 1 else
          SEASeriesMultiplyWork.budget context bits bits precision+
            budget context precision ((n+1)/2) (nextHeight context precision bits)+1
termination_by n _ => n
decreasing_by omega

theorem update_length (context : Context) (result base : List Int) (precision exponent : Nat)
    (length : result.length=precision) : (update context result base precision exponent).values.length=precision := by
  unfold update
  split
  · exact SEASeriesMultiplyWork.result_length context result base precision
  · exact length

theorem update_bounds (context : Context) (result base : List Int) (precision exponent bits : Nat)
    (hr : Bounded result bits) (hb : Bounded base bits) :
    Bounded (update context result base precision exponent).values (nextHeight context precision bits) := by
  unfold update
  split
  · have bound := SEASeriesMultiplyWork.result_bounds context result base bits bits precision hr hb
    exact bounded_mono _ _ _ bound (by simpa only [SEASeriesMultiplyWork.width,two_mul] using next_covers_output context precision bits)
  · exact bounded_mono _ _ _ hr (next_ge context precision bits)

theorem update_cost (context : Context) (result base : List Int) (precision exponent bits : Nat)
    (hr : Bounded result bits) (hb : Bounded base bits) :
    (update context result base precision exponent).work≤updateBudget context precision exponent bits := by
  unfold update updateBudget
  split
  · exact SEASeriesMultiplyWork.complete_cost context result base bits bits precision hr hb
  · exact Nat.le_refl _

theorem run_length (context : Context) (precision exponent : Nat) (result base : List Int)
    (length : result.length=precision) : (run context precision exponent result base).values.length=precision := by
  induction exponent using Nat.strong_induction_on generalizing result base with
  | h exponent ih =>
      cases exponent with
      | zero => simpa only [run] using length
      | succ n =>
          have first := update_length context result base precision (n+1) length
          rw [run]
          dsimp only
          split
          · exact first
          · exact ih ((n+1)/2) (by omega) _ _ first

theorem run_cost (context : Context) (precision exponent bits : Nat) (result base : List Int)
    (hr : Bounded result bits) (hb : Bounded base bits) :
    (run context precision exponent result base).work≤budget context precision exponent bits := by
  induction exponent using Nat.strong_induction_on generalizing bits result base with
  | h exponent ih =>
      cases exponent with
      | zero => simp only [run,budget,le_refl]
      | succ n =>
          have firstCost := update_cost context result base precision (n+1) bits hr hb
          have firstBound := update_bounds context result base precision (n+1) bits hr hb
          have squareCost := SEASeriesMultiplyWork.complete_cost context base base bits bits precision hb hb
          have squareBound := SEASeriesMultiplyWork.result_bounds context base base bits bits precision hb hb
          have squareNext := bounded_mono _ _ _ squareBound
            (by simpa only [SEASeriesMultiplyWork.width,two_mul] using next_covers_output context precision bits)
          have later := ih ((n+1)/2) (by omega) _ _ _ firstBound squareNext
          rw [run,budget]
          dsimp only
          by_cases halt : (n+1)/2=0
          · rw [ite_eq_left halt,ite_eq_left halt]
            dsimp only
            omega
          · rw [ite_eq_right halt,ite_eq_right halt]
            dsimp only
            omega

theorem run_bounds (context : Context) (precision exponent bits : Nat) (result base : List Int)
    (hr : Bounded result bits) (hb : Bounded base bits) :
    Bounded (run context precision exponent result base).values (height context precision bits exponent.size) := by
  induction exponent using Nat.strong_induction_on generalizing bits result base with
  | h exponent ih =>
      cases exponent with
      | zero => simpa only [run,Nat.size_zero,height] using hr
      | succ n =>
          have firstBound := update_bounds context result base precision (n+1) bits hr hb
          have squareBound := SEASeriesMultiplyWork.result_bounds context base base bits bits precision hb hb
          have squareNext := bounded_mono _ _ _ squareBound
            (by simpa only [SEASeriesMultiplyWork.width,two_mul] using next_covers_output context precision bits)
          have later := ih ((n+1)/2) (by omega) _ _ _ firstBound squareNext
          have size := half_size (n+1) (by omega)
          rw [run]
          dsimp only
          split
          · rename_i halt
            simp only [halt,Nat.size_zero] at size
            simpa only [size,height] using firstBound
          · rw [height_shift] at later
            simpa only [size] using later

theorem run_counts (context : Context) (precision exponent : Nat) (result base : List Int) :
    (run context precision exponent result base).rounds=(schedule exponent).rounds ∧
      (run context precision exponent result base).updates=(schedule exponent).updates ∧
      (run context precision exponent result base).squares=(schedule exponent).squares := by
  induction exponent using Nat.strong_induction_on generalizing result base with
  | h exponent ih =>
      cases exponent with
      | zero => simp only [run,schedule,and_self]
      | succ n =>
          have later := ih ((n+1)/2) (by omega)
            (update context result base precision (n+1)).values
            (SEASeriesMultiplyWork.multiply context base base precision).values
          rw [run,schedule]
          dsimp only
          by_cases halt : (n+1)/2=0
          · simp only [halt,↓reduceIte,and_self]
          · simp only [halt,↓reduceIte]
            exact ⟨congrArg (·+1) later.1,congrArg (·+(if (n+1)%2=1 then 1 else 0)) later.2.1,
              congrArg (·+1) later.2.2⟩

def one (precision : Nat) : List Int := 1::List.replicate (precision-1) 0

theorem one_length (precision : Nat) (positive : 0<precision) : (one precision).length=precision := by
  simp only [one,List.length_cons,List.length_replicate]
  omega

theorem one_bounded (precision bits : Nat) (positive : 1≤bits) : Bounded (one precision) bits := by
  intro value member
  simp only [one,List.mem_cons,List.mem_replicate] at member
  rcases member with rfl | ⟨_,rfl⟩
  · exact positive
  · simp

def compute (context : Context) (base : List Int) (precision exponent : Nat) : Report :=
  let computed := run context precision exponent (one precision) base
  { computed with work := precision+7+computed.work }

def entryBudget (context : Context) (precision exponent inputBits : Nat) : Nat :=
  precision+7+budget context precision exponent (seedHeight context inputBits)

theorem complete_cost (context : Context) (base : List Int) (precision exponent inputBits : Nat)
    (bounded : Bounded base inputBits) :
    (compute context base precision exponent).work≤entryBudget context precision exponent inputBits := by
  have seed := seed_bounds context inputBits
  exact Nat.add_le_add_left (run_cost context precision exponent (seedHeight context inputBits) _ _
    (one_bounded precision _ seed.2.1) (bounded_mono _ _ _ bounded seed.1)) _

theorem output_length (context : Context) (base : List Int) (precision exponent : Nat) (positive : 0<precision) :
    (compute context base precision exponent).values.length=precision :=
  run_length context precision exponent _ _ (one_length precision positive)

theorem output_bounds (context : Context) (base : List Int) (precision exponent inputBits : Nat)
    (bounded : Bounded base inputBits) :
    Bounded (compute context base precision exponent).values
      (height context precision (seedHeight context inputBits) exponent.size) := by
  have seed := seed_bounds context inputBits
  exact run_bounds context precision exponent (seedHeight context inputBits) _ _
    (one_bounded precision _ seed.2.1) (bounded_mono _ _ _ bounded seed.1)

theorem modular_output_bounds (context : Context) (base : List Int) (precision exponent inputBits p : Nat)
    (mode : context.modulus=some p) (bounded : Bounded base inputBits) :
    Bounded (compute context base precision exponent).values (seedHeight context inputBits) := by
  have seed := seed_bounds context inputBits
  have field : p.size≤seedHeight context inputBits := by simpa only [modulusBits,mode,Option.map_some,Option.getD_some] using seed.2.2
  simpa only [modular_height context precision (seedHeight context inputBits) exponent.size p mode field] using
    output_bounds context base precision exponent inputBits bounded

theorem integer_output_linear (context : Context) (base : List Int) (precision exponent inputBits : Nat)
    (positive : 0<exponent) (bounded : Bounded base inputBits) :
    Bounded (compute context base precision exponent).values
      (2*exponent*(seedHeight context inputBits+precision.size)) := by
  exact bounded_mono _ _ _ (output_bounds context base precision exponent inputBits bounded)
    (integer_height_linear context precision (seedHeight context inputBits) exponent (seed_bounds context inputBits).2.2 positive)

theorem entry_rounds (context : Context) (base : List Int) (precision exponent : Nat) :
    (compute context base precision exponent).rounds=exponent.size :=
  (run_counts context precision exponent _ _).1.trans (rounds_exact exponent)

theorem entry_squares (context : Context) (base : List Int) (precision exponent : Nat) :
    (compute context base precision exponent).squares=exponent.size-1 :=
  (run_counts context precision exponent _ _).2.2.trans (squares_exact exponent)

theorem entry_updates_bound (context : Context) (base : List Int) (precision exponent : Nat) :
    (compute context base precision exponent).updates≤exponent.size :=
  (run_counts context precision exponent _ _).2.1.le.trans (updates_bound exponent)

end Cryptopals.SEASeriesPowerWork
