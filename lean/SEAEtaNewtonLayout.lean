import SEAEtaNewtonHeights
import SEAEtaNewtonWeights
import SEAEtaNewtonWrite

set_option autoImplicit false

/-! Both actual Newton layouts, and their source counter/weight controls.
The retained route shifts by the floor carry; polynomial recovery has
shift zero and its own stage precision. Domains are parameter conditions,
not already-computed arrays or accepted execution transcripts. -/
namespace Cryptopals.SEAEtaNewtonLayout

open SchoofCrtStepWork SEASeriesReductionWork

inductive Route where
  | series
  | polynomial
  deriving DecidableEq

structure Config where
  ell : Nat
  v : Nat
  precision : Nat
  stages : Nat
  sourceBits : Nat

def weight (config : Config) (i : Nat) : Nat := i*config.v/config.ell

def Domain (config : Config) : Prop :=
  0 < config.ell ∧ 2 ≤ config.precision ∧ ∀ i ≤ config.stages,weight config i+1 ≤ config.precision

def target (route : Route) (config : Config) (i : Nat) : Nat :=
  match route with
  | .series => config.precision
  | .polynomial => weight config i+1

def shift (route : Route) (config : Config) (i j : Nat) : Nat :=
  match route with
  | .series => SEAEtaNewtonWeights.carry config.ell config.v i j
  | .polynomial => 0

def retained (route : Route) (config : Config) (i j : Nat) : Nat := target route config i-shift route config i j

def cap (config : Config) : Nat := config.ell+config.v+config.precision+config.stages+1

def indexBits (config : Config) : Nat := (cap config).size+1

def controls (route : Route) (config : Config) (i j : Nat) : Nat :=
  charge j i+charge j 1+charge i j+10+
    match route with
    | .series => charge (weight config i) (weight config j)+
        charge ((weight config i-weight config j : Nat) : Int) (weight config (i-j))+8
    | .polynomial => 0

def controlBudget (config : Config) : Nat := 5*(2*indexBits config+1)^2+18

def finalCost (i j : Nat) : Nat := charge j i+1

def finalBudget (config : Config) : Nat := (2*indexBits config+1)^2+1

def sourceBits (context : Context) (config : Config) (j : Nat) : Nat :=
  match context.modulus with
  | none => j*config.sourceBits
  | some p => p.size

def coefficientBits (context : Context) (config : Config) (i : Nat) : Nat :=
  match context.modulus with
  | none => SEAEtaNewtonHeights.coefficientBits config.sourceBits config.precision config.stages i
  | some p => p.size

def productBits (context : Context) (config : Config) (i : Nat) : Nat :=
  match context.modulus with
  | none => i*SEAEtaNewtonHeights.slope config.sourceBits config.precision config.stages-config.stages.size
  | some p => p.size

def totalBits (context : Context) (config : Config) (i : Nat) : Nat := productBits context config i+config.stages.size

theorem target_positive (route : Route) (config : Config) (i : Nat) (domain : Domain config) :
    0 < target route config i := by
  have room := domain.2.1
  cases route <;> dsimp only [target] <;> omega

theorem target_inside (route : Route) (config : Config) (i : Nat)
    (domain : Domain config) (stage : i ≤ config.stages) : target route config i ≤ config.precision := by
  cases route with
  | series => exact Nat.le_refl _
  | polynomial => exact domain.2.2 i stage

theorem shift_cases (route : Route) (config : Config) (i j : Nat)
    (domain : Domain config) (within : j ≤ i) : shift route config i j=0 ∨ shift route config i j=1 := by
  cases route with
  | series => exact SEAEtaNewtonWeights.carry_cases config.ell config.v i j domain.1 within
  | polynomial => exact Or.inl rfl

theorem shift_fits (route : Route) (config : Config) (i j : Nat)
    (domain : Domain config) (within : j ≤ i) : shift route config i j < target route config i := by
  cases route with
  | series =>
      have room := domain.2.1
      have bound := SEAEtaNewtonWeights.carry_le_one config.ell config.v i j domain.1 within
      dsimp only [shift,target]
      omega
  | polynomial => dsimp only [shift,target]; omega

theorem retained_domain (route : Route) (config : Config) (i j : Nat)
    (domain : Domain config) (stage : i ≤ config.stages) (within : j ≤ i) :
    0 < retained route config i j ∧ retained route config i j ≤ config.precision ∧
      shift route config i j+retained route config i j=target route config i := by
  have carry := shift_fits route config i j domain within
  have inside := target_inside route config i domain stage
  dsimp only [retained]
  omega

theorem previous_index (i j : Nat) (positive : 0 < j) (within : j ≤ i) : i-j < i := by omega

theorem counter_bits (config : Config) (value : Nat) (inside : value ≤ cap config) :
    (value : Int).natAbs.size ≤ indexBits config :=
  SEAEtaNewtonWrite.native_index_bits value (cap config) inside

theorem weight_inside (config : Config) (i : Nat) (domain : Domain config) (stage : i ≤ config.stages) :
    weight config i ≤ cap config := by
  have bound := domain.2.2 i stage
  dsimp only [cap]
  omega

theorem complete_controls (route : Route) (config : Config) (i j : Nat)
    (domain : Domain config) (stage : i ≤ config.stages) (within : j ≤ i) :
    controls route config i j ≤ controlBudget config := by
  have iCap : i ≤ cap config := by dsimp only [cap]; omega
  have jCap : j ≤ cap config := by omega
  have iBits := counter_bits config i iCap
  have jBits := counter_bits config j jCap
  have oneBits : (1 : Int).natAbs.size ≤ indexBits config := by dsimp only [indexBits]; simp
  have a := charge_bound j i (indexBits config) jBits iBits
  have b := charge_bound j 1 (indexBits config) jBits oneBits
  have c := charge_bound i j (indexBits config) iBits jBits
  have wi := weight_inside config i domain stage
  have wj := weight_inside config j domain (by omega)
  have wk := weight_inside config (i-j) domain (by omega)
  have d := charge_bound (weight config i) (weight config j) (indexBits config)
    (counter_bits config _ wi) (counter_bits config _ wj)
  have e := charge_bound ((weight config i-weight config j : Nat) : Int) (weight config (i-j)) (indexBits config)
    (counter_bits config _ (by omega)) (counter_bits config _ wk)
  cases route <;> dsimp only [controls,controlBudget] <;> omega

theorem complete_final_control (config : Config) (i j : Nat)
    (stage : i ≤ config.stages) (next : j ≤ i+1) : finalCost i j ≤ finalBudget config := by
  have iCap : i ≤ cap config := by dsimp only [cap]; omega
  have jCap : j ≤ cap config := by dsimp only [cap]; omega
  have bound := charge_bound j i (indexBits config) (counter_bits config j jCap) (counter_bits config i iCap)
  dsimp only [finalCost,finalBudget]
  omega

theorem integer_total_bits (context : Context) (config : Config) (i : Nat)
    (mode : context.modulus=none) (positive : 0 < i) :
    totalBits context config i=i*SEAEtaNewtonHeights.slope config.sourceBits config.precision config.stages := by
  have reserve := SEAEtaNewtonHeights.term_reserves_sum_bits config.sourceBits config.precision config.stages i 1 (by omega) (by omega)
  simp only [totalBits,productBits,mode]
  omega

theorem unit_base_bits (context : Context) (config : Config) : 1 ≤ coefficientBits context config 0 := by
  cases mode : context.modulus with
  | none => simp only [coefficientBits,mode,SEAEtaNewtonHeights.base_coefficient,le_refl]
  | some p =>
      have positive : 1 ≤ p := by have := context.valid p mode; omega
      have bits := Nat.size_le_size positive
      simpa only [coefficientBits,mode,show Nat.size 1=1 by decide] using bits

theorem signed_subtractions (config : Config) (i j : Nat) (domain : Domain config) (within : j ≤ i) :
    ((weight config i-weight config j : Nat) : Int)=(weight config i : Int)-(weight config j : Int) ∧
      (shift .series config i j : Int)=(weight config i : Int)-(weight config j : Int)-(weight config (i-j) : Int) := by
  have floors := SEAEtaNewtonWeights.floor_carry config.ell config.v i j domain.1 within
  have signed := SEAEtaNewtonWeights.signed_shift config.ell config.v i j domain.1 within
  have monotone : weight config j ≤ weight config i := (Nat.le_add_right _ _).trans floors.1
  constructor
  · have equation := congrArg (fun n : Nat => (n : Int)) (Nat.sub_add_cancel monotone)
    simp only [Nat.cast_add] at equation
    linarith only [equation]
  · exact signed.symm

end Cryptopals.SEAEtaNewtonLayout
