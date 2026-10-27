import ManualSquareRootBitWork

set_option autoImplicit false

/-! The fixed-degree-two specialization of Python's general integer_root.
Its small/bit-length exits, repeated degree-minus-one arithmetic, manual
power-one route, shifted initialization and final Newton round are paid.
No square-root oracle occurs in the program. Platform power/shift helpers
remain reference implementations of the explicit integer operations. -/
namespace Cryptopals.PythonSquareRootPolicyWork

open EuclideanWorkBound ManualSquareRootBitWork

theorem value_lt_binary_power (value : Nat) : value<2^value := by
  induction value with
  | zero => decide
  | succ value ih => rw [pow_succ]; have := Nat.two_pow_pos value; omega

theorem size_le_value (value : Nat) : value.size≤value := Nat.size_le.mpr (value_lt_binary_power value)

def step (value estimate : Nat) : Nat :=
  ((2-1)*estimate+value/estimate^(2-1))/2

theorem step_eq (value estimate : Nat) : step value estimate=next value estimate := by
  simp only [step,next,Nat.reduceSub,one_mul,pow_one]

def extraCost (estimate : Nat) : Nat :=
  2*divisionCharge 2 1+divisionCharge 1 estimate+estimate.size+3

def extraBudget (bits : Nat) : Nat := 2*divisionCharge 2 1+(bits+2)^2+bits+3

theorem extra_cost (estimate bits : Nat) (bounded : estimate.size≤bits) :
    extraCost estimate≤extraBudget bits := by
  have multiplication := SchoofCrtInverseWork.mixed_division_charge 1 estimate 1 bits (by decide) bounded
  unfold extraCost extraBudget
  nlinarith

structure Report where
  value : Nat
  rounds : Nat
  work : Nat

def run (value estimate : Nat) : Report :=
  let updated := step value estimate
  let paid := roundCost value estimate+extraCost estimate
  if _smaller : updated<estimate then
    let later := run value updated
    ⟨later.value,later.rounds+1,paid+later.work⟩
  else ⟨estimate,1,paid⟩
termination_by estimate

theorem run_erasure (value estimate : Nat) :
    ((run value estimate).value,(run value estimate).rounds)=
      ManualIntegerSquareRoot.iterate value estimate := by
  induction estimate using Nat.strong_induction_on with
  | h estimate ih =>
      rw [run,ManualIntegerSquareRoot.iterate]
      simp only [step_eq]
      split
      · rename_i smaller
        change (estimate+value/estimate)/2<estimate at smaller
        rw [ite_eq_left smaller]
        exact congrArg (fun pair : Nat×Nat => (pair.1,pair.2+1)) (ih _ smaller)
      · rename_i stopped
        change ¬(estimate+value/estimate)/2<estimate at stopped
        rw [ite_eq_right stopped]

def roundAllowance (bits : Nat) : Nat := roundBudget bits+extraBudget bits

theorem run_cost (value estimate bits : Nat) (large : 2≤bits)
    (hv : value.size≤bits) (he : estimate.size≤bits) :
    (run value estimate).work≤(run value estimate).rounds*roundAllowance bits := by
  induction estimate using Nat.strong_induction_on with
  | h estimate ih =>
      have base := round_cost_bound value estimate bits large hv he
      have extra := extra_cost estimate bits he
      rw [run]
      dsimp only
      split
      · rename_i smaller
        have later := ih _ smaller ((Nat.size_le_size (Nat.le_of_lt smaller)).trans he)
        change roundCost value estimate+extraCost estimate+(run value (step value estimate)).work≤
          ((run value (step value estimate)).rounds+1)*roundAllowance bits
        unfold roundAllowance at *
        nlinarith
      · change roundCost value estimate+extraCost estimate≤1*roundAllowance bits
        unfold roundAllowance
        omega

theorem run_exact (value estimate : Nat) (upper : value<(estimate+1)*(estimate+1)) :
    (run value estimate).value=Nat.sqrt value := by
  have erased := congrArg Prod.fst (run_erasure value estimate)
  exact erased.trans (ManualIntegerSquareRoot.iterate_exact value estimate upper)

theorem run_rounds_bound (value estimate bits : Nat) (he : estimate.size≤bits)
    (upper : value<(estimate+1)*(estimate+1)) : (run value estimate).rounds≤bits+2 := by
  have erased := congrArg Prod.snd (run_erasure value estimate)
  have rounds := ManualIntegerSquareRoot.iterate_cost_log value estimate upper
  have logarithm := logarithm_bits (estimate-Nat.sqrt value) bits
    ((Nat.size_le_size (Nat.sub_le estimate _)).trans he)
  omega

def guardCost (value : Nat) : Nat :=
  divisionCharge value 0+divisionCharge 2 1+divisionCharge value 2+8+
    if value<2 then 0 else divisionCharge 2 1+value.size+divisionCharge 2 value.size+6

def guardBudget (bits : Nat) : Nat := 5*(2*bits+3)^2+bits+14

theorem guard_cost (value bits : Nat) (large : 2≤bits) (hv : value.size≤bits) :
    guardCost value≤guardBudget bits := by
  have zero := SchoofCrtInverseWork.mixed_division_charge value 0 bits bits hv (by change 0≤bits; omega)
  have constant := SchoofCrtInverseWork.mixed_division_charge 2 1 bits bits
    (by change 2≤bits; omega) (by change 1≤bits; omega)
  have small := SchoofCrtInverseWork.mixed_division_charge value 2 bits bits hv (by change 2≤bits; omega)
  have countBits : value.size.size≤bits := (size_le_value _).trans hv
  have count := SchoofCrtInverseWork.mixed_division_charge 2 value.size bits bits
    (by change 2≤bits; omega) countBits
  unfold guardCost guardBudget
  split <;> nlinarith

def initializationCost (value : Nat) : Nat :=
  value.size+divisionCharge value.size 2+divisionCharge (value.size+2) 1+
    divisionCharge (value.size+1) 2+(shiftedStart value).size+14

def initializationBudget (bits : Nat) : Nat := 2*bits+3*(2*bits+5)^2+14

theorem initialization_cost (value bits : Nat) (large : 2≤value.size) (hv : value.size≤bits) :
    initializationCost value ≤ initializationBudget bits := by
  have sizeBits : value.size.size≤bits+2 := by have := size_le_value value.size; omega
  have sumBits : (value.size+2).size≤bits+2 := (size_le_value _).trans (by omega)
  have lowerBits : (value.size+1).size≤bits+2 := (size_le_value _).trans (by omega)
  have first := SchoofCrtInverseWork.mixed_division_charge value.size 2 (bits+2) bits sizeBits (by change 2≤bits; omega)
  have second := SchoofCrtInverseWork.mixed_division_charge (value.size+2) 1 (bits+2) bits sumBits (by change 1≤bits; omega)
  have third := SchoofCrtInverseWork.mixed_division_charge (value.size+1) 2 (bits+2) bits lowerBits (by change 2≤bits; omega)
  have shifted := (shifted_start_bits value large).trans hv
  unfold initializationCost initializationBudget
  nlinarith

def compute (value : Nat) : Report :=
  if value<2 then ⟨value,0,guardCost value⟩ else
    if 2≥value.size then ⟨1,0,guardCost value⟩ else
      let result := run value (shiftedStart value)
      ⟨result.value,result.rounds,guardCost value+initializationCost value+result.work⟩

def budget (bits : Nat) : Nat := guardBudget bits+initializationBudget bits+(bits+2)*roundAllowance bits

theorem bit_exit_exact (value : Nat) (large : 2≤value) (narrow : value.size≤2) : Nat.sqrt value=1 := by
  have within := Nat.size_le.mp narrow
  norm_num at within
  apply (Nat.eq_sqrt.mpr ?_).symm
  constructor <;> nlinarith

theorem exact_root (value : Nat) : (compute value).value=Nat.sqrt value := by
  unfold compute
  split
  · rename_i small
    rcases (show value=0 ∨ value=1 by omega) with rfl|rfl <;> rfl
  · rename_i large
    split
    · rename_i narrow
      exact (bit_exit_exact value (by omega) narrow).symm
    · exact run_exact value _ (shifted_start_upper value)

theorem complete_cost (value bits : Nat) (large : 2≤bits) (hv : value.size≤bits) :
    (compute value).work≤budget bits := by
  have guard := guard_cost value bits large hv
  unfold compute
  split
  · change guardCost value≤budget bits
    unfold budget; omega
  · rename_i notSmall
    split
    · change guardCost value≤budget bits
      unfold budget; omega
    · rename_i notNarrow
      have valueBits : 2≤value.size := by omega
      have initial := initialization_cost value bits valueBits hv
      have shifted := (shifted_start_bits value valueBits).trans hv
      have rounds := run_rounds_bound value (shiftedStart value) bits shifted (shifted_start_upper value)
      have paid := run_cost value (shiftedStart value) bits large hv shifted
      have scaled := Nat.mul_le_mul_right (roundAllowance bits) rounds
      change guardCost value+initializationCost value+(run value (shiftedStart value)).work≤budget bits
      unfold budget
      omega

theorem root_bounds (value : Nat) :
    (compute value).value^2≤value ∧ value<((compute value).value+1)^2 := by
  rw [exact_root]
  simpa only [pow_two] using And.intro (Nat.sqrt_le value) (Nat.lt_succ_sqrt value)

theorem field_rounds (value : Nat) (large : 5≤value) :
    (compute value).rounds=(ManualIntegerSquareRoot.iterate value (shiftedStart value)).2 := by
  have size : 2<value.size := by
    by_contra small
    have within := Nat.size_le.mp (show value.size≤2 by omega)
    norm_num at within
    omega
  unfold compute
  rw [ite_eq_right (by omega),ite_eq_right (by omega)]
  exact congrArg Prod.snd (run_erasure value (shiftedStart value))

end Cryptopals.PythonSquareRootPolicyWork
