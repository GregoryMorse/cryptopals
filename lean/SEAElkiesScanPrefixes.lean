import SEAElkiesScanProgram

set_option autoImplicit false

/-! Exact reached reports for head-row failure/rejection, failed point
advance and last-row completion. No unreached increment or addition is
charged on a split, and the final row has no addition call. -/
namespace Cryptopals.SEAElkiesScanPrefixes

open SchoofPointRuntime SchoofReachedWork SchoofPointBranchRules
open SEAElkiesScanControl SEAElkiesScanProgram

abbrev Point := SEAElkiesScanProgram.Point
abbrev Value := SEAElkiesScanProgram.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem row_split (ctx : Context p height width) (ell scalar cursor : Nat) (rest : List Nat)
    (low : List Int) (leading : Int) (input : List Int) (frobenius seed current : Point)
    (history : List Nat) (state : Runtime) (value : Value)
    (failed : (SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).result=.error value) :
    execute ctx ell low leading input frobenius seed (scalar::rest) cursor current history state=
      ⟨.error value,(SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).state,
        guardFee ell scalar+(SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).cost+2⟩ := by
  rw [execute,SchoofPointScalarWork.charge_report,bind_split _ _ state value failed]
  simp only [Nat.add_assoc]

theorem row_rejected (ctx : Context p height width) (ell scalar cursor : Nat) (rest : List Nat)
    (low : List Int) (leading : Int) (input : List Int) (frobenius seed current : Point)
    (history : List Nat) (state : Runtime)
    (rejected : (SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).result=.ok none) :
    execute ctx ell low leading input frobenius seed (scalar::rest) cursor current history state=
      ⟨.ok none,(SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).state,
        guardFee ell scalar+(SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).cost+6⟩ := by
  rw [execute,SchoofPointScalarWork.charge_report,bind_returned _ _ state none rejected]
  simp only [returnRun,Nat.add_assoc]

theorem advance_split (ctx : Context p height width) (ell scalar nextScalar cursor : Nat) (rest : List Nat)
    (low : List Int) (leading : Int) (input : List Int) (frobenius seed current : Point)
    (history saved : List Nat) (state : Runtime) (value : Value)
    (returned : (SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).result=.ok (some saved))
    (failed : (SchoofPointHostWork.addHost ctx input current seed
      (SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).state).result=.error value) :
    execute ctx ell low leading input frobenius seed (scalar::nextScalar::rest) cursor current history state=
      ⟨.error value,(SchoofPointHostWork.addHost ctx input current seed
          (SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).state).state,
        guardFee ell scalar+(SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).cost+
          advanceFee ell scalar+(SchoofPointHostWork.addHost ctx input current seed
            (SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).state).cost+4⟩ := by
  rw [execute,SchoofPointScalarWork.charge_report,bind_returned _ _ state (some saved) returned]
  simp only [List.isEmpty_cons,Bool.false_eq_true,ite_false,SchoofPointScalarWork.charge_report]
  rw [bind_split _ _ _ value failed]
  simp only [Nat.add_assoc]

theorem last_return (ctx : Context p height width) (ell scalar cursor : Nat)
    (low : List Int) (leading : Int) (input : List Int) (frobenius seed current : Point)
    (history saved : List Nat) (state : Runtime)
    (returned : (SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).result=.ok (some saved)) :
    execute ctx ell low leading input frobenius seed [scalar] cursor current history state=
      ⟨.ok (some saved),(SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).state,
        guardFee ell scalar+(SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).cost+
          advanceFee ell scalar+incrementFee scalar+guardFee ell (scalar+1)+9⟩ := by
  rw [execute,SchoofPointScalarWork.charge_report,bind_returned _ _ state (some saved) returned]
  simp only [List.isEmpty_nil,ite_true,execute,SchoofPointScalarWork.charge_report,returnRun,Nat.add_assoc]

end Cryptopals.SEAElkiesScanPrefixes
