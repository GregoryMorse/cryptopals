import SEACoefficientIndices
import SEAUnreducedTripleWork

set_option autoImplicit false

/-! The exact source-order sums of the two curve recurrences and the
exponential recurrence. Operand heights come from original coefficient
bounds; row capacities come from the original precision. Zero terms are
included in both the values and the multiplication counts. -/
namespace Cryptopals.SEACoefficientSums

open SEAUnreducedTripleWork

def Within (bits : Nat) (cells : Nat→Int) : Prop := ∀ i, (cells i).natAbs.size ≤ bits

def directPairs (k : Nat) (cells : Nat→Int) : List (Int×Int) :=
  (SEACoefficientIndices.linear k).map fun h => (cells h,cells (k-1-h))

def squarePairs (n : Nat) (differential : Nat→Int) : List (Int×Int) :=
  (SEACoefficientIndices.square n).map fun i => (differential i,differential (n-i))

def cubeTerms (n : Nat) (cells : Nat→Int) : List Term :=
  (SEACoefficientIndices.cube n).map fun pair => ⟨cells pair.1,cells pair.2,cells (n-pair.1-pair.2)⟩

def expTerms (n : Nat) (logarithm coefficients : Nat→Int) : List Term :=
  (List.range n).map fun i => ⟨(i+1 : Nat),logarithm (i+1),coefficients (n-1-i)⟩

def direct (k : Nat) (cells : Nat→Int) := SEASeriesDotWork.full (directPairs k cells) 0
def square (n : Nat) (cells : Nat→Int) := SEASeriesDotWork.full (squarePairs n cells) 0
def cube (n : Nat) (cells : Nat→Int) := run (cubeTerms n cells) 0
def exponential (n : Nat) (logarithm coefficients : Nat→Int) := run (expTerms n logarithm coefficients) 0

def PairWithin (bits : Nat) (pairs : List (Int×Int)) : Prop :=
  ∀ pair∈pairs, pair.1.natAbs.size ≤ bits ∧ pair.2.natAbs.size ≤ bits

theorem pair_original_cost (pairs : List (Int×Int)) (bits capacity : Nat)
    (fits : pairs.length ≤ capacity) (bounded : PairWithin bits pairs) :
    (SEASeriesDotWork.full pairs 0).work ≤ capacity*SEASeriesDotWork.stepBudget (2*bits+capacity.size)+1 := by
  have envelope := SEASeriesDotWork.uniform_envelope pairs bits bits capacity fits bounded
  have operands : ∀ pair∈pairs, pair.1.natAbs.size ≤ 2*bits+capacity.size ∧ pair.2.natAbs.size ≤ 2*bits+capacity.size := by
    intro pair member
    have bound := bounded pair member
    constructor <;> omega
  have cost := SEASeriesDotWork.full_complete_cost pairs 0 (2*bits+capacity.size) operands
    (by simpa only [Int.natAbs_zero,Nat.zero_add,show bits+bits=2*bits by omega] using envelope)
  exact cost.trans (Nat.add_le_add_right (Nat.mul_le_mul_right _ fits) _)

theorem pair_original_bits (pairs : List (Int×Int)) (bits capacity : Nat)
    (fits : pairs.length ≤ capacity) (bounded : PairWithin bits pairs) :
    (SEASeriesDotWork.full pairs 0).value.natAbs.size ≤ 2*bits+capacity.size := by
  have envelope := SEASeriesDotWork.uniform_envelope pairs bits bits capacity fits bounded
  rw [SEASeriesDotWork.full_value_erasure,Int.zero_add]
  apply Nat.size_le.mpr
  have bound := SEASeriesDotWork.mass_nonnegative_total pairs
  have strict := bound.trans_lt envelope
  simpa only [show bits+bits=2*bits by omega] using strict

theorem direct_length (k : Nat) (cells : Nat→Int) : (directPairs k cells).length=k-2 := by
  simp only [directPairs,List.length_map,SEACoefficientIndices.linear_length]

theorem square_length (n : Nat) (cells : Nat→Int) : (squarePairs n cells).length=n-1 := by
  simp only [squarePairs,List.length_map,SEACoefficientIndices.square_length]

theorem cube_length (n : Nat) (cells : Nat→Int) : (cubeTerms n cells).length=(SEACoefficientIndices.cube n).length := by
  simp only [cubeTerms,List.length_map]

theorem exp_length (n : Nat) (logarithm coefficients : Nat→Int) : (expTerms n logarithm coefficients).length=n := by
  simp only [expTerms,List.length_map,List.length_range]

theorem direct_operands (k bits : Nat) (cells : Nat→Int) (bounded : Within bits cells) :
    PairWithin bits (directPairs k cells) := by
  intro pair member
  obtain ⟨index,_,rfl⟩ := List.mem_map.mp member
  exact ⟨bounded _,bounded _⟩

theorem square_operands (n bits : Nat) (cells : Nat→Int) (bounded : Within bits cells) :
    PairWithin bits (squarePairs n cells) := by
  intro pair member
  obtain ⟨index,_,rfl⟩ := List.mem_map.mp member
  exact ⟨bounded _,bounded _⟩

theorem cube_operands (n bits : Nat) (cells : Nat→Int) (bounded : Within bits cells) :
    FactorsWithin bits (cubeTerms n cells) := by
  intro term member
  obtain ⟨indices,_,rfl⟩ := List.mem_map.mp member
  exact ⟨bounded _,bounded _,bounded _⟩

theorem exp_operands (n bits capacity : Nat) (fits : n ≤ capacity) (logarithm coefficients : Nat→Int)
    (hl : Within bits logarithm) (hc : Within bits coefficients) :
    FactorsWithin (bits+capacity.size) (expTerms n logarithm coefficients) := by
  intro term member
  obtain ⟨i,indexMember,rfl⟩ := List.mem_map.mp member
  have index : i<n := List.mem_range.mp indexMember
  have size := Nat.size_le_size (by omega : i+1 ≤ capacity)
  refine ⟨?_,(hl _).trans (by omega),(hc _).trans (by omega)⟩
  simpa only [Int.natAbs_natCast] using size.trans (by omega : capacity.size ≤ bits+capacity.size)

theorem direct_cost (k bits capacity : Nat) (fits : k ≤ capacity) (cells : Nat→Int) (bounded : Within bits cells) :
    (direct k cells).work ≤ capacity*SEASeriesDotWork.stepBudget (2*bits+capacity.size)+1 := by
  exact pair_original_cost _ bits capacity (by rw [direct_length]; omega) (direct_operands k bits cells bounded)

theorem direct_bits (k bits capacity : Nat) (fits : k ≤ capacity) (cells : Nat→Int) (bounded : Within bits cells) :
    (direct k cells).value.natAbs.size ≤ 2*bits+capacity.size :=
  pair_original_bits _ bits capacity (by rw [direct_length]; omega) (direct_operands k bits cells bounded)

theorem square_cost (n bits capacity : Nat) (fits : n ≤ capacity) (cells : Nat→Int) (bounded : Within bits cells) :
    (square n cells).work ≤ capacity*SEASeriesDotWork.stepBudget (2*bits+capacity.size)+1 :=
  pair_original_cost _ bits capacity (by rw [square_length]; omega) (square_operands n bits cells bounded)

theorem square_bits (n bits capacity : Nat) (fits : n ≤ capacity) (cells : Nat→Int) (bounded : Within bits cells) :
    (square n cells).value.natAbs.size ≤ 2*bits+capacity.size :=
  pair_original_bits _ bits capacity (by rw [square_length]; omega) (square_operands n bits cells bounded)

theorem cube_cost (n bits capacity : Nat) (fits : n ≤ capacity) (cells : Nat→Int) (bounded : Within bits cells) :
    (cube n cells).work ≤ (capacity+1)^2*stepBudget (3*bits+((capacity+1)^2).size)+1 := by
  apply original_input_cost _ bits ((capacity+1)^2) _ (cube_operands n bits cells bounded)
  rw [cube_length]
  exact (SEACoefficientIndices.cube_capacity n).trans (by gcongr)

theorem cube_bits (n bits capacity : Nat) (fits : n ≤ capacity) (cells : Nat→Int) (bounded : Within bits cells) :
    (cube n cells).value.natAbs.size ≤ 3*bits+((capacity+1)^2).size := by
  apply original_input_result_bits _ bits ((capacity+1)^2) _ (cube_operands n bits cells bounded)
  rw [cube_length]
  exact (SEACoefficientIndices.cube_capacity n).trans (by gcongr)

theorem exp_cost (n bits capacity : Nat) (fits : n ≤ capacity) (logarithm coefficients : Nat→Int)
    (hl : Within bits logarithm) (hc : Within bits coefficients) :
    (exponential n logarithm coefficients).work ≤ capacity*stepBudget (3*(bits+capacity.size)+capacity.size)+1 :=
  original_input_cost _ (bits+capacity.size) capacity (by rw [exp_length]; exact fits)
    (exp_operands n bits capacity fits logarithm coefficients hl hc)

theorem exp_bits (n bits capacity : Nat) (fits : n ≤ capacity) (logarithm coefficients : Nat→Int)
    (hl : Within bits logarithm) (hc : Within bits coefficients) :
    (exponential n logarithm coefficients).value.natAbs.size ≤ 3*(bits+capacity.size)+capacity.size :=
  original_input_result_bits _ (bits+capacity.size) capacity (by rw [exp_length]; exact fits)
    (exp_operands n bits capacity fits logarithm coefficients hl hc)

theorem source_multiplication_counts (n k : Nat) (cells logarithm coefficients : Nat→Int) :
    (direct k cells).products=k-2 ∧ (square n cells).products=n-1 ∧
      (cube n cells).multiplications=2*(SEACoefficientIndices.cube n).length ∧
      (exponential n logarithm coefficients).multiplications=2*n := by
  simp only [direct,square,cube,exponential,SEASeriesDotWork.full_products,multiplications_exact,
    direct_length,square_length,cube_length,exp_length,and_self]

end Cryptopals.SEACoefficientSums
