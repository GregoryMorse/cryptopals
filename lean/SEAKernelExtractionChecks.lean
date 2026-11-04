import SEAKernelExtractionMeaning
import SEAKernelZeroScan
import SEACoefficientDirectStructure
import SEAElkiesPartialWork

set_option autoImplicit false
set_option Elab.async false

/-! Actual short-circuit residual/monic rejection and final kernel return.
The source's accepted output is derived from triangular elimination and
canonical representatives, not supplied as a successful check premise.
The cost bound also covers malformed/rejected canonical inputs. -/
namespace Cryptopals.SEAKernelExtractionChecks

open SEAKernelExtractionPrograms SEAKernelSeriesPrograms

def values (degree : Nat) (cells : Cells) : List Int := SEACoefficientDirectStructure.values degree cells

def copyReserve (csharp : Bool) (degree : Nat) : Nat := if csharp then 1 else 2*(degree+1)+1

def controls (degree : Nat) : Nat := 3*(degree+2)*counterBudget (degree+1)+10

def compute (csharp : Bool) (degree : Nat) (state : State) : SEAWorkResult.Result (List Int) :=
  let checked := SEAKernelZeroScan.scan (values degree state.residual)
  if checked.allZero then
    ⟨if state.kernel degree=1 then some (values degree state.kernel) else none,
      checked.work+SchoofCrtStepWork.charge (state.kernel degree) 1+copyReserve csharp degree+controls degree+9⟩
  else ⟨none,checked.work+copyReserve csharp degree+controls degree+6⟩

def budget (p degree : Nat) : Nat :=
  SEAKernelZeroScan.budget (degree+1) p.size+(2*(p.size+2)+1)^2+
    2*(degree+1)+controls degree+10

theorem values_length (degree : Nat) (cells : Cells) : (values degree cells).length=degree+1 :=
  SEACoefficientDirectStructure.values_length degree cells

theorem values_bits (p degree : Nat) (cells : Cells) (valid : Canonical p cells) :
    SEASeriesReductionWork.Bounded (values degree cells) p.size := by
  intro value member
  obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
  exact SchoofCrtStepWork.canonical_bits _ p p.size (valid i) (Nat.le_refl _)

theorem zero_scan_iff (degree : Nat) (cells : Cells) :
    (SEAKernelZeroScan.scan (values degree cells)).allZero=true ↔ ∀ i, i ≤ degree → cells i=0 := by
  rw [SEAKernelZeroScan.true_iff]
  constructor
  · intro zero i within
    exact zero (cells i) (List.mem_ofFn.mpr ⟨⟨i,by omega⟩,rfl⟩)
  · intro zero value member
    obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
    exact zero i (by omega)

theorem copy_bound (csharp : Bool) (degree : Nat) : copyReserve csharp degree ≤ 2*(degree+1)+1 := by
  cases csharp <;> simp [copyReserve]

theorem complete_cost (csharp : Bool) (p degree : Nat) (state : State) (valid : Valid p state) :
    (compute csharp degree state).work ≤ budget p degree := by
  have scanning := SEAKernelZeroScan.complete_cost (values degree state.residual) p.size (values_bits p degree state.residual valid.1)
  rw [values_length] at scanning
  have monic := SchoofCrtStepWork.charge_bound (state.kernel degree) 1 (p.size+2)
    ((SchoofCrtStepWork.canonical_bits _ p p.size (valid.2 degree) (Nat.le_refl _)).trans (by omega))
    (by change 1 ≤ p.size+2; omega)
  have copying := copy_bound csharp degree
  dsimp only [compute]
  by_cases passed : (SEAKernelZeroScan.scan (values degree state.residual)).allZero=true
  · rw [ite_eq_left passed]
    dsimp only
    unfold budget
    omega
  · rw [ite_eq_right passed]
    dsimp only
    unfold budget
    omega

theorem returns_of_checks (csharp : Bool) (degree : Nat) (state : State)
    (zero : ∀ i, i ≤ degree → state.residual i=0) (monic : state.kernel degree=1) :
    (compute csharp degree state).value=some (values degree state.kernel) := by
  have checked := (zero_scan_iff degree state.residual).mpr zero
  simp only [compute,checked,monic,ite_true]

theorem returned_value (csharp : Bool) (degree : Nat) (state : State) (answer : List Int)
    (returned : (compute csharp degree state).value=some answer) : answer=values degree state.kernel := by
  dsimp only [compute] at returned
  by_cases passed : (SEAKernelZeroScan.scan (values degree state.residual)).allZero=true
  · rw [ite_eq_left passed] at returned
    dsimp only at returned
    by_cases monic : state.kernel degree=1
    · rw [ite_eq_left monic] at returned
      exact (Option.some.inj returned).symm
    · rw [ite_eq_right monic] at returned
      contradiction
  · rw [ite_eq_right passed] at returned
    contradiction

theorem complete_residual_zero (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (unit target : Nat → ZMod p) (constant : unit 0=1) (powers : Nat → List Int)
    (table : SEAKernelExtractionMeaning.PowersRefine p degree unit powers)
    (incoming : Cells) (valid : Canonical p incoming) (meaning : ∀ i, i ≤ degree → (incoming i : ZMod p)=target i)
    (i : Nat) (within : i ≤ degree) : (run csharp p degree powers incoming (degree+1)).state.residual i=0 := by
  have canonical := (run_valid csharp p degree (Fact.out : Nat.Prime p).pos powers incoming valid (degree+1)).1 i
  have field := SEAKernelExtractionMeaning.complete_residual_field_zero csharp p degree unit target constant powers table incoming meaning i within
  exact SEAElkiesPartialWork.canonical_int_eq p _ 0 canonical
    ⟨le_refl _,by exact_mod_cast (Fact.out : Nat.Prime p).pos⟩ (by simpa only [Int.cast_zero] using field)

theorem complete_monic (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (coefficients logarithm : Nat → ZMod p) (powers : Nat → List Int)
    (table : SEAKernelExtractionMeaning.PowersRefine p degree (SEAElkiesKernelSeriesExtraction.wpUnit coefficients) powers)
    (incoming : Cells) (valid : Canonical p incoming)
    (meaning : ∀ i, i ≤ degree → (incoming i : ZMod p)=SEAElkiesKernelSeriesExtraction.expStream logarithm i) :
    (run csharp p degree powers incoming (degree+1)).state.kernel degree=1 := by
  have canonical := (run_valid csharp p degree (Fact.out : Nat.Prime p).pos powers incoming valid (degree+1)).2 degree
  have field := SEAKernelExtractionMeaning.complete_series_monic csharp p degree coefficients logarithm powers table incoming meaning
  exact SEAElkiesPartialWork.canonical_int_eq p _ 1 canonical
    ⟨by norm_num,by exact_mod_cast (Fact.out : Nat.Prime p).one_lt⟩ (by simpa only [Int.cast_one] using field)

end Cryptopals.SEAKernelExtractionChecks
