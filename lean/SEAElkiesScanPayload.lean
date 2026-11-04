import SEAElkiesScanSafety
import SchoofReducedTraceOperands
import SchoofSignedTraceOperands

set_option autoImplicit false
set_option Elab.async false

/-! The actual selection error is a reduced, failed unit query, and is
constant on a signed component. These concrete instances discharge the
payload hypotheses of the existing manual split dispatcher. -/
namespace Cryptopals.SEAElkiesScanPayload

open SchoofPointRuntime SchoofReducedTraceOperands SchoofSignedTraceOperands

abbrev Point := SEAElkiesScanProgram.Point
abbrev Value := SEAElkiesScanProgram.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem failed_query (ctx : Context p height width) (ell : Nat) (low : List Int) (leading : Int)
    (input : List Int) (frobenius seed : Point) (value : Value)
    (failed : SEAElkiesScanSelection.reference ctx ell low leading input frobenius seed=.error value) :
    uncached ctx value=none := by
  cases scanned : SEAElkiesScanBudget.reference ctx ell low leading input frobenius seed with
  | error coordinate =>
      have same : coordinate=value := by simpa only [SEAElkiesScanSelection.reference,scanned,Except.bind,Except.error.injEq] using failed
      subst value
      exact SEAElkiesScanVisits.reference_error ctx ell low leading input frobenius seed seed _ [] coordinate scanned
  | ok answer => simp only [SEAElkiesScanSelection.reference,scanned,Except.bind] at failed; cases failed

theorem failed_reduced (ctx : Context p height width) (ell : Nat) (low : List Int) (leading : Int)
    (input : List Int) (frobenius seed : Point)
    (hf : ReducedPoint p ctx.initial.length frobenius) (hs : ReducedPoint p ctx.initial.length seed) (value : Value)
    (failed : SEAElkiesScanSelection.reference ctx ell low leading input frobenius seed=.error value) :
    ReducedValue p ctx.initial.length value :=
  SEAElkiesScanSafety.failed_payload ctx (ReducedValue p ctx.initial.length) (SchoofReducedTraceOperands.manual_closed ctx)
    input (coefficient_reduced ctx input) ell low leading frobenius seed (point_valid _ _ hf) (point_valid _ _ hs) value failed

theorem failed_constant (ctx : Context p height width) (ell : Nat) (low : List Int) (leading : Int)
    (input : List Int) (frobenius seed : Point) (hf : ConstantPoint frobenius) (hs : ConstantPoint seed) (value : Value)
    (failed : SEAElkiesScanSelection.reference ctx ell low leading input frobenius seed=.error value) : Constant value :=
  SEAElkiesScanSafety.failed_payload ctx Constant (SchoofSignedTraceOperands.manual_closed ctx)
    input (coefficient_constant ctx input) ell low leading frobenius seed
    ⟨hf.1,hf.2.1,hf.2.2⟩ ⟨hs.1,hs.2.1,hs.2.2⟩ value failed

end Cryptopals.SEAElkiesScanPayload
