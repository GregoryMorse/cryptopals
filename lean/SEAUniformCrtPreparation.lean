import SEAUniformRows
import SEAUniformScalarPrices

set_option autoImplicit false
set_option Elab.async false

/-! Uniform paid CRT preparation. The source's precheck is used before
bounding construction counts by the public limit: rejected huge candidate
products pay sorting/partition/precheck but never imaginary construction.
This preserves the actual budget guard in the final complexity route. -/
namespace Cryptopals.SEAUniformCrtPreparation

open SEAUniformRows SEAUniformScalarPrices SEAControllerFallback SchoofCrtStepWork

def width (count maximum : Nat) : Nat := 1+count*maximum.size

def orderingPrice (count maximum : Nat) : Nat :=
  SEACrtOrderingWork.rowsBudget maximum.size count count+2*count+8

def partitionPrice (count maximum : Nat) : Nat :=
  count*(SEACrtPartitionWork.stepBudget (width count maximum) count+3)+1

def combinationUnit (maximum room limit : Nat) : Nat :=
  let bits := room+2*maximum.size+2
  inversePrice maximum.size bits+SEACrtCombinationWork.rowsBudget bits limit maximum+(2*bits+1)^2+4

def combinationPrice (count maximum limit : Nat) : Nat := count*combinationUnit maximum (width count maximum) limit+1

def corePrice (count maximum traceBits baseBits limit : Nat) : Nat :=
  2*combinationPrice count maximum limit+
    2*signedPrice (width count maximum) (traceBits+baseBits+2*width count maximum+2) limit

def precheckPrice (bits limit : Nat) : Nat := 3*(2*(2*bits+limit.size+4)+1)^2+5

def price (count maximum traceBits baseBits limit : Nat) : Nat :=
  orderingPrice count maximum+partitionPrice count maximum+precheckPrice (width count maximum) limit+
    corePrice count maximum traceBits baseBits limit+11

theorem ordering_budget (count maximum : Nat) (observations : List Observation) (bounded : Bounded count maximum observations) :
    SEACrtOrderingWork.budget observations ≤ orderingPrice count maximum := by
  have length := bounded.length
  have lengthBits := Nat.size_le_size length
  have keys := SEAControllerEnvelopeWidths.key_fold_bound observations maximum.size
    (fun item member => Nat.size_le_size (bounded.rows item member).candidates)
  unfold SEACrtOrderingWork.budget orderingPrice SEACrtOrderingWork.rowsBudget SEACrtOrderingWork.insertBudget
    SEACrtOrderingWork.unitBudget SEACrtOrderingWork.administration
  gcongr

theorem partition_budget (count maximum : Nat) (observations : List Observation) (bounded : Bounded count maximum observations) :
    SEACrtPartitionWork.budget observations ≤ partitionPrice count maximum := by
  have length := bounded.length
  have lengthBits := Nat.size_le_size length
  have rows := (count_sum observations maximum bounded.rows).trans (Nat.mul_le_mul_right _ length)
  have room : 1+SEACrtPartitionWork.remainingBits observations ≤ width count maximum := by unfold width; omega
  unfold SEACrtPartitionWork.budget partitionPrice SEACrtPartitionWork.stepBudget SEACrtOrderingWork.administration
  gcongr

theorem combination_rows (observations : List Observation) (maximum bits room limit : Nat)
    (bounded : ∀ item ∈ observations, Row maximum item) (fits : bits+observations.length*maximum.size ≤ room) :
    SEACrtCombinationWork.limitedBudget observations bits limit ≤ observations.length*combinationUnit maximum room limit+1 := by
  induction observations generalizing bits with
  | nil => simp only [SEACrtCombinationWork.limitedBudget, List.length_nil, Nat.zero_mul, Nat.zero_add, le_refl]
  | cons item rest ih =>
      have row := bounded item List.mem_cons_self
      have modulus := Nat.size_le_size row.modulus
      have values := value_fold item.candidates maximum.size row.values
      have candidates := row.candidates
      have cell : SEACrtCombinationWork.cellBits bits item ≤ room+2*maximum.size+2 := by
        unfold SEACrtCombinationWork.cellBits
        simp only [List.length_cons] at fits
        omega
      have inverse := inverse_budget item.ell.toNat (SEACrtCombinationWork.cellBits bits item)
        maximum.size (room+2*maximum.size+2) modulus cell
      have rows : SEACrtCombinationWork.rowsBudget (SEACrtCombinationWork.cellBits bits item) limit item.candidates.length ≤
          SEACrtCombinationWork.rowsBudget (room+2*maximum.size+2) limit maximum := by
        unfold SEACrtCombinationWork.rowsBudget SEACrtCombinationWork.rowBudget SEACrtStepWork.arithmeticBudget
        gcongr
      have charged : (2*SEACrtCombinationWork.cellBits bits item+1)^2 ≤ (2*(room+2*maximum.size+2)+1)^2 := by gcongr
      have later := ih (bits+item.ell.toNat.size) (fun row member => bounded row (List.mem_cons_of_mem _ member))
        (by simp only [List.length_cons, Nat.add_mul, Nat.one_mul] at fits; omega)
      simp only [SEACrtCombinationWork.limitedBudget, List.length_cons, Nat.add_mul, Nat.one_mul]
      dsimp only [combinationUnit] at later ⊢
      omega

theorem combination_budget (count maximum limit : Nat) (observations : List Observation) (bounded : Bounded count maximum observations) :
    SEACrtCombinationWork.limitedBudget observations 1 limit ≤ combinationPrice count maximum limit := by
  have length := bounded.length
  have scaled := Nat.mul_le_mul_right maximum.size length
  have paid := combination_rows observations maximum 1 (width count maximum) limit bounded.rows (by unfold width; omega)
  exact paid.trans (Nat.add_le_add_right (Nat.mul_le_mul_right _ length) 1)

theorem precheck_budget (left right limit bits : Nat) (leftWidth : left.size ≤ bits) (rightWidth : right.size ≤ bits) :
    charge 2 right+charge left (2*right)+charge (left+2*right) limit+5 ≤ precheckPrice bits limit := by
  have doubled := product_bits 2 right 2 bits (by decide) rightWidth
  have doubleAbs : (2*(right : Int)).natAbs.size ≤ bits+2 := by
    simp only [Int.natAbs_mul, Int.natAbs_natCast]
    change (2*right).size ≤ bits+2
    omega
  have added := SEAFieldScalarWork.sum_bits (left : Int) (2*(right : Int)) (bits+2)
    (by simp only [Int.natAbs_natCast]; omega) doubleAbs
  let room := 2*bits+limit.size+4
  have first := charge_bound 2 right room (by change 2 ≤ room; dsimp only [room]; omega)
    (by simp only [Int.natAbs_natCast]; dsimp only [room]; omega)
  have second := charge_bound left (2*right) room
    (by simp only [Int.natAbs_natCast]; dsimp only [room]; omega)
    (by dsimp only [room]; omega)
  have third := charge_bound (left+2*right) limit room
    (by dsimp only [room]; omega)
    (by simp only [Int.natAbs_natCast]; dsimp only [room]; omega)
  unfold precheckPrice
  dsimp only [room] at first second third
  omega

theorem grouped_precheck_budget (count maximum limit : Nat) (observations : List Observation) (bounded : Bounded count maximum observations) :
    SEACrtPreparationProgram.precheckCost (SEACrtPreparationProgram.groups observations) limit ≤ precheckPrice (width count maximum) limit := by
  have groups := groups_bounded count maximum observations bounded
  have valid := (SEACrtPreparationProgram.groups_valid observations).1
  apply precheck_budget
  · rw [valid.1]
    exact candidate_count_size count maximum _ groups.1
  · rw [valid.2]
    exact candidate_count_size count maximum _ groups.2

theorem core_budget (count maximum traceBits baseBits limit : Nat) (trace : Int) (base : Nat) (observations : List Observation)
    (bounded : Bounded count maximum observations) (traceWidth : trace.natAbs.size ≤ traceBits) (baseWidth : base.size ≤ baseBits)
    (precheck : (SEACrtPreparationProgram.groups observations).leftCount+2*(SEACrtPreparationProgram.groups observations).rightCount ≤ limit) :
    SEACrtPreparationWork.coreBudget trace base (SEACrtPreparationProgram.groups observations) limit ≤
      corePrice count maximum traceBits baseBits limit := by
  have groups := groups_bounded count maximum observations bounded
  have leftMod := product_size count maximum _ groups.1
  have rightMod := product_size count maximum _ groups.2
  have left := combination_budget count maximum limit _ groups.1
  have right := combination_budget count maximum limit _ groups.2
  have room : SEACrtPreparationWork.bits trace base (SEACrtPreparationProgram.groups observations) ≤
      traceBits+baseBits+2*width count maximum+2 := by
    unfold SEACrtPreparationWork.bits width at *
    omega
  have signedLeft := signed_budget (SEAControllerPrimePartition59.product (SEACrtPreparationProgram.groups observations).left)
    (SEACrtPreparationWork.bits trace base (SEACrtPreparationProgram.groups observations))
    (SEACrtPreparationProgram.groups observations).leftCount (width count maximum)
    (traceBits+baseBits+2*width count maximum+2) limit leftMod room (by omega)
  have signedRight := signed_budget (SEAControllerPrimePartition59.product (SEACrtPreparationProgram.groups observations).right)
    (SEACrtPreparationWork.bits trace base (SEACrtPreparationProgram.groups observations))
    (SEACrtPreparationProgram.groups observations).rightCount (width count maximum)
    (traceBits+baseBits+2*width count maximum+2) limit rightMod room (by omega)
  unfold SEACrtPreparationWork.coreBudget corePrice
  omega

theorem complete_cost (csharp : Bool) (count maximum traceBits baseBits limit : Nat) (trace : Int) (base : Nat) (observations : List Observation)
    (bounded : Bounded count maximum observations) (traceWidth : trace.natAbs.size ≤ traceBits) (baseWidth : base.size ≤ baseBits)
    (ready : SEAControllerExactCompletion.PrimeReady observations base) (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    (SEACrtPreparationProgram.compute csharp trace base observations limit).work ≤ price count maximum traceBits baseBits limit := by
  have prepare := SEACrtPartitionWork.preparation_complete_cost observations
  have ordered := ordering_budget count maximum observations bounded
  have partitioned := partition_budget count maximum observations bounded
  have checked := grouped_precheck_budget count maximum limit observations bounded
  rw [SEACrtPreparationProgram.work_schedule csharp trace base observations limit ready]
  by_cases exceeded : limit < (SEACrtPreparationProgram.groups observations).leftCount+2*(SEACrtPreparationProgram.groups observations).rightCount
  · simp only [exceeded, ite_true]
    unfold price
    omega
  · have precheck : (SEACrtPreparationProgram.groups observations).leftCount+2*(SEACrtPreparationProgram.groups observations).rightCount ≤ limit := by omega
    have built := (SEACrtPreparationWork.construction_complete_cost csharp trace base observations limit ready nonempty precheck).trans
      (core_budget count maximum traceBits baseBits limit trace base observations bounded traceWidth baseWidth precheck)
    simp only [exceeded, ite_false]
    unfold price
    omega

end Cryptopals.SEAUniformCrtPreparation
