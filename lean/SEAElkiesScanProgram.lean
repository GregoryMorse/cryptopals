import SEAElkiesSignedRowWork
import SEAElkiesScanControl
import SchoofPointScalarWork

set_option autoImplicit false

/-! The complete incremental half scan. This program uses the proved
source row and actual host-policy point addition. Rejection and split
stop the current component; match ambiguity never stops it early. -/
namespace Cryptopals.SEAElkiesScanProgram

open SchoofPointRuntime SchoofReachedWork SchoofPointBranchRules
open SEAElkiesScanControl

abbrev Point := SEAElkiesSignedOppositeWork.Point
abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def execute (ctx : Context p height width) (ell : Nat)
    (low : List Int) (leading : Int) (input : List Int) (frobenius seed : Point) :
    List Nat → Nat → Point → List Nat → Run Runtime Value (Option (List Nat))
  | [],cursor,_,history => SchoofPointScalarWork.charge (guardFee ell cursor) (returnRun (some history) 4)
  | scalar::rest,_,current,history =>
      SchoofPointScalarWork.charge (guardFee ell scalar)
        (bind (SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history)
          (fun answer => match answer with
            | none => returnRun none 4
            | some saved => SchoofPointScalarWork.charge (advanceFee ell scalar)
                (if rest.isEmpty then SchoofPointScalarWork.charge (incrementFee scalar)
                    (execute ctx ell low leading input frobenius seed rest (scalar+1) current saved)
                 else bind (SchoofPointHostWork.addHost ctx input current seed)
                   (fun next => SchoofPointScalarWork.charge (incrementFee scalar)
                     (execute ctx ell low leading input frobenius seed rest (scalar+1) next saved)))))

noncomputable def reference (ctx : Context p height width) (ell : Nat)
    (low : List Int) (leading : Int) (input : List Int) (frobenius seed : Point) :
    List Nat → Point → List Nat → Except Value (Option (List Nat))
  | [],_,history => .ok (some history)
  | scalar::rest,current,history =>
      (SEAElkiesSignedRowWork.reference ctx ell scalar low leading frobenius current history).bind
        (fun answer => match answer with
          | none => .ok none
          | some saved =>
              if rest.isEmpty then reference ctx ell low leading input frobenius seed rest current saved
              else (SchoofPointAdditionWork.addReference ctx input current seed).bind
                (fun next => reference ctx ell low leading input frobenius seed rest next saved))

def budget (ctx : Context p height width) (low : List Int) (leading : Int)
    (bits counterBits : Nat) : List Nat → Nat → Nat
  | [],_ => controlBudget bits+5
  | _::rest,count =>
      SEAElkiesSignedRowWork.genericBudget ctx low leading bits count counterBits+
        SchoofPointHostWork.addBudget ctx+budget ctx low leading bits counterBits rest (count+2)+
        3*controlBudget bits+20

def post (bits count rows : Nat) : Option (List Nat) → Prop :=
  SEAElkiesSignedRowWork.OptionGood bits (count+2*rows)

end Cryptopals.SEAElkiesScanProgram
