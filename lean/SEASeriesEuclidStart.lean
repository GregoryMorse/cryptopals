import EuclidInverseWork
import SEASeriesReductionWork

set_option autoImplicit false

/-! The unreduced C# Euclidean start and Python's reduced start coincide
after their first transition. The unreduced entry is charged separately;
the actual terminal signed coefficient is bounded before multiplication. -/
namespace Cryptopals.SEASeriesEuclidStart

open EuclidCoefficientInvariant EuclidInverseTrace EuclidInverseWork EuclideanWorkBound

def rawInitial (value modulus : Nat) : State := ⟨value,modulus,1,0⟩

theorem first_next_same (value modulus : Nat) :
    next (rawInitial value modulus) = next (initial value modulus) := by
  simp only [next,rawInitial,initial,mul_zero,sub_zero,Nat.mod_mod]

theorem terminal_same (value modulus : Nat) (positive : 0 < modulus) :
    terminal (rawInitial value modulus) = terminal (initial value modulus) := by
  conv_lhs => rw [terminal]
  split
  next zero =>
    have impossible : modulus=0 := zero
    omega
  next nonzero =>
    conv_rhs => rw [terminal]
    split
    next zero =>
      have impossible : modulus=0 := zero
      omega
    next _ => exact congrArg terminal (first_next_same value modulus)

theorem after_first_valid (value modulus : Nat) (positive : 0 < modulus) :
    Valid modulus (next (rawInitial value modulus)) := by
  rw [first_next_same]
  exact next_valid modulus _ (initial_valid value modulus positive) (Nat.ne_of_gt positive)

theorem reached_tail_valid (value modulus : Nat) (positive : 0 < modulus) :
    ∀ state ∈ trace (next (rawInitial value modulus)), Valid modulus state :=
  trace_valid modulus _ (after_first_valid value modulus positive)

theorem terminal_coefficient_bound (value modulus : Nat) (positive : 0 < modulus) :
    (terminal (rawInitial value modulus)).oldS.natAbs ≤ modulus := by
  rw [terminal_same value modulus positive]
  exact (terminal_valid modulus _ (initial_valid value modulus positive)).oldSBound

theorem terminal_coefficient_bits (value modulus bits : Nat) (positive : 0 < modulus)
    (within : modulus.size ≤ bits) : (terminal (rawInitial value modulus)).oldS.natAbs.size ≤ bits :=
  (Nat.size_le_size (terminal_coefficient_bound value modulus positive)).trans within

theorem terminal_gcd (value modulus : Nat) :
    (terminal (rawInitial value modulus)).oldR = Nat.gcd value modulus := by
  have same := congrArg Prod.fst (terminal_refines (rawInitial value modulus))
  exact same.trans (SubgroupArithmetic57.inverse_loop_gcd value modulus 1 0)

theorem terminal_coefficient_law (value modulus : Nat) :
    ((terminal (rawInitial value modulus)).oldS : ZMod modulus) * (value : ZMod modulus) =
      ((terminal (rawInitial value modulus)).oldR : ZMod modulus) := by
  have law := SubgroupArithmetic57.inverse_loop_invariant modulus (value : ZMod modulus)
    value modulus 1 0 (by simp) (by simp)
  have same := terminal_refines (rawInitial value modulus)
  have first := congrArg Prod.fst same
  have second := congrArg Prod.snd same
  change (terminal (rawInitial value modulus)).oldR = (SubgroupArithmetic57.inverseLoop value modulus 1 0).1 at first
  change (terminal (rawInitial value modulus)).oldS = (SubgroupArithmetic57.inverseLoop value modulus 1 0).2 at second
  rw [first,second]
  exact law

theorem first_step_cost (value modulus valueBits modulusBits : Nat)
    (positive : 0 < modulus) (hv : value.size ≤ valueBits) (hm : modulus.size ≤ modulusBits) :
    stepCost (rawInitial value modulus) ≤ roundBudget (valueBits+modulusBits) := by
  let bits := valueBits+modulusBits
  have vb : value < 2^bits := Nat.size_le.mp (show value.size ≤ bits by dsimp only [bits]; omega)
  have mb : modulus < 2^bits := Nat.size_le.mp (show modulus.size ≤ bits by dsimp only [bits]; omega)
  have one : 1 < 2^bits := lt_of_lt_of_le (by omega : 1<modulus+1) (by omega)
  have first := division_charge_bound value modulus bits vb mb
  have second := division_charge_bound (value/modulus) modulus bits ((Nat.div_le_self _ _).trans_lt vb) mb
  have third := division_charge_bound value (value/modulus*modulus) bits vb ((Nat.div_mul_le_self _ _).trans_lt vb)
  have fourth := division_charge_bound (value/modulus) 0 bits ((Nat.div_le_self _ _).trans_lt vb) (by positivity)
  have fifth := division_charge_bound 1 0 bits one (by positivity)
  simp only [stepCost,rawInitial,Int.natAbs_zero,Int.natAbs_one,mul_zero]
  unfold roundBudget
  dsimp only [bits] at *
  nlinarith

def rawBudget (valueBits modulusBits : Nat) : Nat :=
  roundBudget (valueBits+modulusBits) + EuclidInverseWork.budget modulusBits

theorem raw_complete_cost (value modulus valueBits modulusBits : Nat)
    (positive : 0 < modulus) (hv : value.size ≤ valueBits) (hm : modulus.size ≤ modulusBits) :
    EuclidInverseWork.cost (rawInitial value modulus) ≤ rawBudget valueBits modulusBits := by
  have first := first_step_cost value modulus valueBits modulusBits positive hv hm
  have later := cost_binary_bound modulus _ (after_first_valid value modulus positive) modulusBits (Nat.size_le.mp hm)
  rw [EuclidInverseWork.cost]
  split
  next zero =>
    have impossible : modulus=0 := zero
    omega
  next _ => exact Nat.add_le_add first later

theorem raw_rounds_bound (value modulus bits : Nat) (within : modulus.size ≤ bits) :
    steps value modulus ≤ 2*bits+1 := steps_binary_bound value modulus bits (Nat.size_le.mp within)

end Cryptopals.SEASeriesEuclidStart
