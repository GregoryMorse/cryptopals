import SEAUniformRows
import SEAUniformScalarPrices
import SEAResolvePreludeWork

set_option autoImplicit false
set_option Elab.async false

/-! Uniform singleton CRT, centering and resolve-guard prices. The CRT
induction carries the remaining width potential, so repeated updates are
priced from the original count/maximum rather than observed moduli. -/
namespace Cryptopals.SEAUniformSingletonPrices

open SEAUniformRows SEAUniformScalarPrices SEAControllerFallback SchoofCrtStepWork

def controlPrice (maximum : Nat) : Nat := (2*(maximum.size+1)+1)^2+maximum+4

def unitPrice (maximum width copyLimit : Nat) : Nat :=
  controlPrice maximum+crtStepPrice maximum.size (width+2*maximum.size+2)+copyLimit+6

def singletonPrice (count maximum : Nat) : Nat := count*unitPrice maximum (1+count*maximum.size) count+1

def centerPrice (traceBits modulusBits bound : Nat) : Nat :=
  let width := traceBits+modulusBits+bound.size+3
  2*(2*width+1)^2+width+6

def guardsPrice (modulusBits fullBits bound pointCount : Nat) : Nat :=
  let width := modulusBits+fullBits+(2*bound).size+pointCount.size+1
  2*charge 2 bound+3*(2*width+1)^2+11

theorem control_budget (maximum : Nat) (item : Observation) (bounded : Row maximum item) :
    SEACrtSingletonWork.controlCost item ≤ controlPrice maximum := by
  have length := bounded.candidates
  have compared := charge_bound item.candidates.length 1 (maximum.size+1)
    (by simp only [Int.natAbs_natCast]; exact (Nat.size_le_size length).trans (Nat.le_succ _))
    (by change 1 ≤ maximum.size+1; omega)
  unfold SEACrtSingletonWork.controlCost controlPrice
  omega

theorem rows_budget (observations : List Observation) (maximum bits width copyLimit : Nat)
    (bounded : ∀ item ∈ observations, Row maximum item) (room : bits+observations.length*maximum.size ≤ width) :
    SEACrtSingletonWork.rowsBudget observations bits copyLimit ≤ observations.length*unitPrice maximum width copyLimit+1 := by
  induction observations generalizing bits with
  | nil => simp only [SEACrtSingletonWork.rowsBudget, List.length_nil, Nat.zero_mul, Nat.zero_add, le_refl]
  | cons item rest ih =>
      have row := bounded item List.mem_cons_self
      have controlled := control_budget maximum item row
      have modulus := Nat.size_le_size row.modulus
      have chosen := chosen_bits maximum item row
      have current : SEACrtSingletonWork.rowBits bits item ≤ width+2*maximum.size+2 := by
        unfold SEACrtSingletonWork.rowBits
        simp only [List.length_cons] at room
        omega
      have checked := step_budget item.ell.toNat (SEACrtSingletonWork.rowBits bits item)
        maximum.size (width+2*maximum.size+2) modulus current
      have tail := fun item member => bounded item (List.mem_cons_of_mem _ member)
      simp only [SEACrtSingletonWork.rowsBudget]
      split
      · have later := ih (bits+item.ell.toNat.size) tail (by simp only [List.length_cons, Nat.add_mul, Nat.one_mul] at room; omega)
        simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
        unfold unitPrice at later ⊢
        omega
      · have later := ih bits tail (by simp only [List.length_cons, Nat.add_mul, Nat.one_mul] at room; omega)
        simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
        unfold unitPrice at later ⊢
        omega

theorem singleton_budget (count maximum : Nat) (observations : List Observation) (bounded : Bounded count maximum observations) :
    SEACrtSingletonWork.budget observations ≤ singletonPrice count maximum := by
  have scaled := Nat.mul_le_mul_right maximum.size bounded.length
  have length := bounded.length
  have paid := rows_budget observations maximum 1 (1+count*maximum.size) observations.length bounded.rows (by omega)
  have monotone : observations.length*unitPrice maximum (1+count*maximum.size) observations.length+1 ≤ singletonPrice count maximum := by
    unfold singletonPrice unitPrice
    gcongr
  exact paid.trans monotone

theorem singleton_complete_cost (csharp : Bool) (count maximum : Nat) (observations : List Observation)
    (bounded : Bounded count maximum observations) :
    (SEACrtSingletonWork.compute csharp observations).work ≤ singletonPrice count maximum :=
  (SEACrtSingletonWork.complete_cost csharp observations).trans (singleton_budget count maximum observations bounded)

theorem center_budget (trace : Int) (modulus bound traceBits modulusBits : Nat)
    (traceWidth : trace.natAbs.size ≤ traceBits) (modulusWidth : modulus.size ≤ modulusBits) :
    SEAResolvePreludeWork.centerBudget trace modulus bound ≤ centerPrice traceBits modulusBits bound := by
  unfold SEAResolvePreludeWork.centerBudget SEAResolvePreludeWork.centerBits centerPrice
  dsimp only
  gcongr

theorem guards_budget (modulus full bound pointCount modulusBits fullBits count : Nat)
    (modulusWidth : modulus.size ≤ modulusBits) (fullWidth : full.size ≤ fullBits) (points : pointCount ≤ count) :
    SEAResolvePreludeWork.guardsCost modulus full bound pointCount ≤ guardsPrice modulusBits fullBits bound count := by
  let width := modulusBits+fullBits+(2*bound).size+count.size+1
  have doubled : (2*(bound : Int)).natAbs.size ≤ width := by
    simp only [Int.natAbs_mul, Int.natAbs_natCast]
    change (2*bound).size ≤ width
    dsimp only [width]
    omega
  have modulusCompared := charge_bound modulus (2*bound) width
    (by simp only [Int.natAbs_natCast]; dsimp only [width]; omega)
    doubled
  have fullCompared := charge_bound full (2*bound) width
    (by simp only [Int.natAbs_natCast]; dsimp only [width]; omega)
    doubled
  have countBits := Nat.size_le_size points
  have pointCompared := charge_bound pointCount 0 width
    (by simp only [Int.natAbs_natCast]; dsimp only [width]; omega) (by simp)
  unfold SEAResolvePreludeWork.guardsCost guardsPrice
  dsimp only
  dsimp only [width] at modulusCompared fullCompared pointCompared
  omega

end Cryptopals.SEAUniformSingletonPrices
