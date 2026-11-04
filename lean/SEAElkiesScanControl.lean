import SEAElkiesSignedMatchesWork

set_option autoImplicit false

/-! Source half-scan indices, query allowances and scalar-control work.
The final scalar is incremented and the terminal loop test is paid, but
there is no point advance after that scalar. -/
namespace Cryptopals.SEAElkiesScanControl

def indices (ell : Nat) : List Nat := List.range' 1 ((ell-1)/2)

def queries (rows : Nat) : Nat := 8*rows+6*(rows-1)

theorem indices_length (ell : Nat) : (indices ell).length=(ell-1)/2 := by
  simp [indices]

theorem indices_legal (ell scalar : Nat) (member : scalar ∈ indices ell) :
    0 < scalar ∧ 2*scalar < ell := by
  have inside := List.mem_range'.mp member
  exact (SEAElkiesSignedMatchesWork.half_scan_domain ell scalar).mp ⟨by omega,by omega⟩

theorem indices_nodup (ell : Nat) : (indices ell).Nodup := List.nodup_range'

theorem queries_zero : queries 0=0 := by rfl

theorem queries_one : queries 1=8 := by rfl

theorem queries_step (rows : Nat) :
    queries (rows+1)=8+(if rows=0 then 0 else 6)+queries rows := by
  by_cases empty : rows=0
  · subst rows; rfl
  · simp only [ite_eq_right empty]
    unfold queries
    omega

theorem queries_linear (rows : Nat) : queries rows ≤ 14*rows := by
  unfold queries
  omega

def guardFee (ell scalar : Nat) : Nat :=
  SchoofSchoolbookWork.charge ell 1+SchoofSchoolbookWork.charge ell 2+
    SchoofSchoolbookWork.charge scalar (((ell-1)/2:Nat):Int)+ell.size+scalar.size+8

def advanceFee (ell scalar : Nat) : Nat := guardFee ell scalar+2

def incrementFee (scalar : Nat) : Nat := SchoofSchoolbookWork.charge scalar 1+scalar.size+4

def controlBudget (bits : Nat) : Nat := 4*(2*bits+4)^2+2*bits+16

theorem guard_fee_bound (ell scalar bits : Nat) (he : ell.size ≤ bits) (hs : scalar.size ≤ bits) :
    guardFee ell scalar ≤ controlBudget bits := by
  have hd : ((ell-1)/2).size ≤ bits := (Nat.size_le_size (by omega)).trans he
  have a := SchoofSubtractionRowWork.charge_of_sizes (ell:Int) 1 bits 1 he (by decide)
  have b := SchoofSubtractionRowWork.charge_of_sizes (ell:Int) 2 bits 2 he (by decide)
  have c := SchoofSubtractionRowWork.charge_of_sizes (scalar:Int) (((ell-1)/2:Nat):Int) bits bits hs hd
  unfold guardFee controlBudget
  nlinarith

theorem advance_fee_bound (ell scalar bits : Nat) (he : ell.size ≤ bits) (hs : scalar.size ≤ bits) :
    advanceFee ell scalar ≤ controlBudget bits := by
  have hd : ((ell-1)/2).size ≤ bits := (Nat.size_le_size (by omega)).trans he
  have a := SchoofSubtractionRowWork.charge_of_sizes (ell:Int) 1 bits 1 he (by decide)
  have b := SchoofSubtractionRowWork.charge_of_sizes (ell:Int) 2 bits 2 he (by decide)
  have c := SchoofSubtractionRowWork.charge_of_sizes (scalar:Int) (((ell-1)/2:Nat):Int) bits bits hs hd
  unfold advanceFee guardFee controlBudget
  nlinarith

theorem increment_fee_bound (scalar bits : Nat) (hs : scalar.size ≤ bits) :
    incrementFee scalar ≤ controlBudget bits := by
  have a := SchoofSubtractionRowWork.charge_of_sizes (scalar:Int) 1 bits 1 hs (by decide)
  unfold incrementFee controlBudget
  nlinarith

theorem next_counter_bound (ell scalar : Nat) (positive : 0 < scalar) (half : 2*scalar < ell) :
    (scalar+1).size ≤ ell.size := Nat.size_le_size (by omega)

end Cryptopals.SEAElkiesScanControl
