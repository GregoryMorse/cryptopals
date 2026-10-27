import SchoofGcdDegreeBridge
import SchoofTwoCubicWork
import SchoofPolynomialGcdWork

set_option autoImplicit false

/-! Complete generated two-torsion residue: normalized cubic, source binary
power including its unused final square, ordinary negation/addition, native
cubic-first gcd and parity comparison. The difference may be empty. -/
namespace Cryptopals.SchoofTwoResidueWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofSignedProductWork SchoofPolynomialArrayBounds
open SchoofFixedCanonicalArrays

theorem source_gcd_length_bound (p : Nat) [Fact (Nat.Prime p)] (left right : List Int)
    (normalized : normalizeFieldArray p left = left) (nonzero : denote p left ≠ 0) :
    (sourceMonicGcd p left right).length ≤ left.length := by
  let output := sourceMonicGcd p left right
  by_cases empty : output = []
  · simp only [show sourceMonicGcd p left right = [] from empty, List.length_nil, Nat.zero_le]
  · have outputNormalized : normalizeFieldArray p output = output := sourceMonicGcd_canonical p left right
    have leftNonempty : left ≠ [] := by
      intro nil
      apply nonzero
      simp only [denote, nil, castCoefficients, fromCoefficients_empty]
    have outputDegree := normalizeFieldArray_natDegree p output (by rw [outputNormalized]; exact empty)
    have leftDegree := normalizeFieldArray_natDegree p left (by rw [normalized]; exact leftNonempty)
    rw [outputNormalized] at outputDegree
    rw [normalized] at leftDegree
    have divides := (sourceMonicGcd_dvd_inputs p left right).2
    have degreeBound := Polynomial.natDegree_le_of_dvd divides nonzero
    change (denote p output).natDegree = output.length - 1 at outputDegree
    change (denote p left).natDegree = left.length - 1 at leftDegree
    change (denote p output).natDegree ≤ (denote p left).natDegree at degreeBound
    rw [outputDegree, leftDegree] at degreeBound
    have outPositive := List.length_pos_of_ne_nil empty
    have leftPositive := List.length_pos_of_ne_nil leftNonempty
    change output.length ≤ left.length
    omega

noncomputable def fixed (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) : List Int :=
  sourceIntegerDifference p (SchoofTwoCubicWork.power csharp p a b).value [0, 1]

theorem fixed_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    normalizeFieldArray p (fixed csharp p a b) = fixed csharp p a b :=
  source_difference_canonical p _ _

theorem fixed_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    (fixed csharp p a b).length ≤ 3 := by
  have length := source_difference_length p (SchoofTwoCubicWork.power csharp p a b).value [0, 1]
  have powerLength := SchoofTwoCubicWork.power_length csharp p a b
  change (fixed csharp p a b).length ≤ max _ _ at length
  simp only [List.length_cons, List.length_nil] at length
  omega

theorem fixed_polynomial (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    denote p (fixed csharp p a b) = denote p (SchoofTwoCubicWork.power csharp p a b).value - X := by
  unfold fixed denote
  rw [sourceIntegerDifference_correct]
  change _ - denote p [0, 1] = _
  rw [SchoofTwoCubicWork.x_polynomial]

noncomputable def gcdResult (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) : List Int :=
  SchoofPolynomialGcdWork.result (!csharp) p (SchoofTwoCubicWork.literal p a b) (fixed csharp p a b)
    (SchoofTwoCubicWork.literal_normalized p (Fact.out : Nat.Prime p).one_lt a b) (fixed_canonical csharp p a b)

theorem gcd_source (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    gcdResult csharp p a b = sourceMonicGcd p (SchoofTwoCubicWork.literal p a b) (fixed csharp p a b) :=
  SchoofPolynomialGcdWork.result_exact _ _ _ _ _ _

theorem gcd_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    (gcdResult csharp p a b).length ≤ 4 := by
  rw [gcd_source]
  have bound := source_gcd_length_bound p (SchoofTwoCubicWork.literal p a b) (fixed csharp p a b)
    (SchoofTwoCubicWork.literal_normalized p (Fact.out : Nat.Prime p).one_lt a b)
    (by rw [SchoofTwoCubicWork.literal_polynomial]; exact (cubic_monic _ _).ne_zero)
  simpa only [SchoofTwoCubicWork.literal_length] using bound

theorem gcd_parity (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic] :
    ((p : Int) + 1 - (Nat.card (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int)) % 2 = 0 ↔
      1 < (gcdResult csharp p a b).length := by
  rw [gcd_source]
  apply SchoofGcdDegreeBridge.trace_mod_two_native_order p large (a : ZMod p) (b : ZMod p)
    (SchoofTwoCubicWork.literal p a b) (fixed csharp p a b)
    (denote p (SchoofTwoCubicWork.power csharp p a b).value)
  · exact SchoofTwoCubicWork.literal_polynomial p a b
  · exact fixed_polynomial csharp p a b
  · have small := SchoofReferencePowerWork.small_fixed p (SchoofTwoCubicWork.low p a b)
      (SchoofTwoCubicWork.power csharp p a b).value 1 (by simp)
      (by simpa only [SchoofTwoCubicWork.low_length] using SchoofTwoCubicWork.power_length csharp p a b)
    rw [show SchoofTwoCubicWork.low p a b ++ [1] = SchoofTwoCubicWork.literal p a b from rfl,
      SchoofTwoCubicWork.literal_polynomial] at small
    exact small.trans (SchoofTwoCubicWork.power_polynomial csharp p a b)

noncomputable def gcdCost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) : Nat :=
  SchoofPolynomialGcdWork.cost (!csharp) p (SchoofTwoCubicWork.literal p a b) (fixed csharp p a b)
    (SchoofTwoCubicWork.literal_normalized p (Fact.out : Nat.Prime p).one_lt a b) (fixed_canonical csharp p a b)

def gcdBudget (height : Nat) : Nat :=
  3 * (SchoofPolynomialEuclidWork.divisionBudget height 5 + 2) +
    EuclidInverseWork.inverseBudget height + SchoofPolynomialArithmeticWork.multiplicationBudget height 5 + 8

theorem gcd_cost_bound (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)]
    (within : p < 2 ^ height) (a b : Int) : gcdCost csharp p a b ≤ gcdBudget height := by
  have actual := SchoofPolynomialGcdWork.cost_bound (!csharp) p (SchoofTwoCubicWork.literal p a b)
    (fixed csharp p a b) (SchoofTwoCubicWork.literal_normalized p (Fact.out : Nat.Prime p).one_lt a b)
    (fixed_canonical csharp p a b) height within
  have fixedLength := fixed_length csharp p a b
  have limit : SchoofPolynomialEuclidWork.initialLimit (SchoofTwoCubicWork.literal p a b) (fixed csharp p a b) = 5 := by
    unfold SchoofPolynomialEuclidWork.initialLimit
    rw [SchoofTwoCubicWork.literal_length]
    omega
  rw [limit] at actual
  have counted := Nat.mul_le_mul_right (SchoofPolynomialEuclidWork.divisionBudget height 5 + 2) fixedLength
  unfold gcdCost gcdBudget
  omega

theorem difference_cost_bound (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)]
    (within : p < 2 ^ height) (a b : Int) :
    SchoofDivisionPrimitiveWork.differenceCost p (SchoofTwoCubicWork.power csharp p a b).value [0, 1] ≤
      SchoofDivisionPrimitiveWork.differenceBudget height 3 := by
  have positive := (Fact.out : Nat.Prime p).pos
  have xCells := canonical_cells p positive [0, 1] (SchoofTwoCubicWork.x_normalized p (Fact.out : Nat.Prime p).one_lt)
  exact SchoofDivisionPrimitiveWork.difference_cost_bound p height 3 positive within _ _
    (SchoofTwoCubicWork.power_bounded csharp p height within a b)
    (canonical_bounded p height 3 within _ xCells (by simp))
    (canonical_cells p positive _ (SchoofTwoCubicWork.power_canonical csharp p a b)) xCells

structure Report where
  power : List Int
  fixed : List Int
  gcd : List Int
  value : Nat
  work : Nat

noncomputable def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) : Report :=
  let g := gcdResult csharp p a b
  ⟨(SchoofTwoCubicWork.power csharp p a b).value, fixed csharp p a b, g,
    if 1 < g.length then 0 else 1,
    SchoofTwoCubicWork.inputCost csharp p a b +
      SchoofReferencePowerWork.cost csharp p (SchoofTwoCubicWork.low p a b) 1 (by simp) p [0, 1] +
      SchoofDivisionPrimitiveWork.differenceCost p (SchoofTwoCubicWork.power csharp p a b).value [0, 1] +
      gcdCost csharp p a b + SchoofSchoolbookWork.charge g.length 1 + 16⟩

def budget (inputHeight height : Nat) : Nat :=
  SchoofTwoCubicWork.inputBudget inputHeight height + SchoofTwoCubicWork.powerBudget height +
    SchoofDivisionPrimitiveWork.differenceBudget height 3 + gcdBudget height + 41

theorem complete_cost (csharp : Bool) (p inputHeight height : Nat) [Fact (Nat.Prime p)]
    (within : p < 2 ^ height) (a b : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    (compute csharp p a b).work ≤ budget inputHeight height := by
  have setup := SchoofTwoCubicWork.input_cost_bound csharp p inputHeight height within a b ha hb
  have powerCost := SchoofTwoCubicWork.power_cost_bound csharp p height within a b
  have difference := difference_cost_bound csharp p height within a b
  have gcd := gcd_cost_bound csharp p height within a b
  have length := gcd_length csharp p a b
  have lengthBits : (gcdResult csharp p a b).length.size ≤ 3 :=
    (Nat.size_le_size length).trans (by decide)
  have comparison := SchoofSubtractionRowWork.charge_of_sizes ((gcdResult csharp p a b).length : Int) 1 3 1
    (by simpa only [Int.natAbs_natCast] using lengthBits) (by decide)
  norm_num at comparison
  dsimp only [compute]
  unfold budget
  omega

theorem exact_residue (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic] :
    (compute csharp p a b).value =
      (((p : Int) + 1 - (Nat.card (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int)) % 2).toNat := by
  have parity := gcd_parity csharp p large a b
  have lower := Int.emod_nonneg ((p : Int) + 1 - (Nat.card
    (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int)) (by decide : (2 : Int) ≠ 0)
  have upper := Int.emod_lt_of_pos ((p : Int) + 1 - (Nat.card
    (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int)) (by decide : (0 : Int) < 2)
  dsimp only [compute]
  split
  next long => rw [parity.mpr long]; rfl
  next short =>
    have notEven := mt parity.mp short
    omega

theorem state_policies_agree (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    let python := compute false p a b
    let csharp := compute true p a b
    (python.power, python.fixed, python.gcd, python.value) =
      (csharp.power, csharp.fixed, csharp.gcd, csharp.value) := by
  have powerSame := SchoofTwoCubicWork.power_policies_agree p a b
  have fixedSame : fixed false p a b = fixed true p a b :=
    congrArg (fun values => sourceIntegerDifference p values [0, 1]) powerSame
  have gcdSame : gcdResult false p a b = gcdResult true p a b := by
    rw [gcd_source, gcd_source, fixedSame]
  dsimp only [compute]
  rw [powerSame, fixedSame, gcdSame]

end Cryptopals.SchoofTwoResidueWork
