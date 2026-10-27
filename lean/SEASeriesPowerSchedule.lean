import SEASeriesMultiplyWork

set_option autoImplicit false

/-! Actual binary-loop depth, omitted terminal square, and input-derived
height schedules. Modular coefficients stay bounded independently of the
exponent; integer heights grow only with the logarithmic loop depth. -/
namespace Cryptopals.SEASeriesPowerSchedule

open SEASeriesReductionWork

def modulusBits (context : Context) : Nat := context.modulus.map Nat.size |>.getD 0
def seedHeight (context : Context) (inputBits : Nat) : Nat := max (max inputBits 1) (modulusBits context)
def nextHeight (context : Context) (precision bits : Nat) : Nat :=
  max bits (outputBits context (2*bits+precision.size))

def height (context : Context) (precision bits : Nat) : Nat→Nat
  | 0 => bits
  | k+1 => nextHeight context precision (height context precision bits k)

theorem bounded_mono (values : List Int) (left right : Nat) (bounded : Bounded values left) (le : left≤right) :
    Bounded values right := fun value member => (bounded value member).trans le

theorem seed_bounds (context : Context) (inputBits : Nat) :
    inputBits≤seedHeight context inputBits ∧ 1≤seedHeight context inputBits ∧ modulusBits context≤seedHeight context inputBits := by
  unfold seedHeight
  omega

theorem next_ge (context : Context) (precision bits : Nat) : bits≤nextHeight context precision bits := Nat.le_max_left _ _

theorem next_covers_output (context : Context) (precision bits : Nat) :
    outputBits context (2*bits+precision.size)≤nextHeight context precision bits := Nat.le_max_right _ _

theorem next_mono (context : Context) (precision left right : Nat) (le : left≤right) :
    nextHeight context precision left≤nextHeight context precision right := by
  cases mode : context.modulus with
  | none => simp only [nextHeight,outputBits,mode]; omega
  | some p => simp only [nextHeight,outputBits,mode]; omega

theorem next_growth (context : Context) (precision bits : Nat) (field : modulusBits context≤bits) :
    nextHeight context precision bits≤2*bits+precision.size := by
  cases mode : context.modulus with
  | none => simp only [nextHeight,outputBits,mode]; omega
  | some p => simp only [modulusBits,mode,Option.map_some,Option.getD_some] at field; simp only [nextHeight,outputBits,mode]; omega

theorem modular_next (context : Context) (precision bits p : Nat) (mode : context.modulus=some p) (field : p.size≤bits) :
    nextHeight context precision bits=bits := by simp only [nextHeight,outputBits,mode]; omega

theorem height_ge (context : Context) (precision bits rounds : Nat) : bits≤height context precision bits rounds := by
  induction rounds with
  | zero => rfl
  | succ rounds ih => exact ih.trans (next_ge context precision _)

theorem height_shift (context : Context) (precision bits rounds : Nat) :
    height context precision (nextHeight context precision bits) rounds=height context precision bits (rounds+1) := by
  induction rounds with
  | zero => rfl
  | succ rounds ih => simp only [height,ih]

theorem height_mono_rounds (context : Context) (precision bits left right : Nat) (le : left≤right) :
    height context precision bits left≤height context precision bits right := by
  exact (monotone_nat_of_le_succ (fun k => next_ge context precision (height context precision bits k))) le

theorem height_exponential_bound (context : Context) (precision bits rounds : Nat) (field : modulusBits context≤bits) :
    height context precision bits rounds+precision.size≤2^rounds*(bits+precision.size) := by
  induction rounds with
  | zero => simp only [height,pow_zero,one_mul,le_refl]
  | succ rounds ih =>
      have growth := next_growth context precision (height context precision bits rounds)
        (field.trans (height_ge context precision bits rounds))
      simp only [height,pow_succ]
      nlinarith

theorem modular_height (context : Context) (precision bits rounds p : Nat)
    (mode : context.modulus=some p) (field : p.size≤bits) : height context precision bits rounds=bits := by
  induction rounds with
  | zero => rfl
  | succ rounds ih => rw [height,ih,modular_next context precision bits p mode field]

theorem half_size (value : Nat) (positive : 0<value) : value.size=(value/2).size+1 := by
  let k := (value/2).size
  have upper := Nat.lt_size_self (value/2)
  have upperBits : value.size≤k+1 := by
    apply Nat.size_le.mpr
    rw [pow_succ]
    dsimp only [k]
    omega
  by_cases zero : k=0
  · have lower := Nat.size_pos.mpr positive
    omega
  · have kpos : 0<k := by omega
    have lower := (Nat.lt_size).mp (show k-1<(value/2).size by change k-1<k; omega)
    have power : 2^k≤value := by
      have joined : k-1+1=k := by omega
      have doubled := Nat.mul_le_mul_left 2 lower
      rw [← joined,pow_succ]
      omega
    have lowerBits := Nat.lt_size.mpr power
    omega

theorem binary_power_bound (value : Nat) (positive : 0<value) : 2^value.size≤2*value := by
  have nonzero : 0<value.size := Nat.size_pos.mpr positive
  have lower := (Nat.lt_size).mp (show value.size-1<value.size by omega)
  have joined : value.size-1+1=value.size := by omega
  rw [← joined,pow_succ]
  omega

structure Counts where
  rounds : Nat
  updates : Nat
  squares : Nat

def schedule : Nat→Counts
  | 0 => ⟨0,0,0⟩
  | n+1 =>
      let half := (n+1)/2
      if half=0 then ⟨1,if (n+1)%2=1 then 1 else 0,0⟩ else
        let later := schedule half
        ⟨later.rounds+1,later.updates+(if (n+1)%2=1 then 1 else 0),later.squares+1⟩
termination_by n => n
decreasing_by omega

theorem rounds_exact (exponent : Nat) : (schedule exponent).rounds=exponent.size := by
  induction exponent using Nat.strong_induction_on with
  | h exponent ih =>
      cases exponent with
      | zero => simp only [schedule,Nat.size_zero]
      | succ n =>
          have size := half_size (n+1) (by omega)
          rw [schedule]
          dsimp only
          split
          · rename_i stopped; simp only [stopped,Nat.size_zero] at size; exact size.symm
          · rw [ih ((n+1)/2) (by omega)]; dsimp only; omega

theorem squares_exact (exponent : Nat) : (schedule exponent).squares=exponent.size-1 := by
  induction exponent using Nat.strong_induction_on with
  | h exponent ih =>
      cases exponent with
      | zero => simp only [schedule,Nat.size_zero,Nat.zero_sub]
      | succ n =>
          have size := half_size (n+1) (by omega)
          rw [schedule]
          dsimp only
          split
          · rename_i stopped; simp only [stopped,Nat.size_zero] at size; dsimp only; omega
          · rename_i continued
            have positive : 0<((n+1)/2).size := Nat.size_pos.mpr (by omega)
            rw [ih ((n+1)/2) (by omega)]
            dsimp only
            omega

theorem updates_bound (exponent : Nat) : (schedule exponent).updates≤exponent.size := by
  induction exponent using Nat.strong_induction_on with
  | h exponent ih =>
      cases exponent with
      | zero => simp only [schedule,Nat.size_zero,le_refl]
      | succ n =>
          have size := half_size (n+1) (by omega)
          have later := ih ((n+1)/2) (by omega)
          rw [schedule]
          dsimp only
          split <;> (try split) <;> dsimp only <;> omega

theorem products_bound (exponent : Nat) : (schedule exponent).updates+(schedule exponent).squares≤2*exponent.size := by
  rw [squares_exact]
  have := updates_bound exponent
  omega

theorem integer_height_linear (context : Context) (precision bits exponent : Nat)
    (field : modulusBits context≤bits) (positive : 0<exponent) :
    height context precision bits exponent.size≤2*exponent*(bits+precision.size) := by
  have heightBound := height_exponential_bound context precision bits exponent.size field
  have binary := Nat.mul_le_mul_right (bits+precision.size) (binary_power_bound exponent positive)
  omega

end Cryptopals.SEASeriesPowerSchedule
