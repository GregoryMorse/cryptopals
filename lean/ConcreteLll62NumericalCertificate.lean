import ConcreteLll62ReceiptBridge00
import ConcreteLll62ReceiptBridge01
import ConcreteLll62ReceiptBridge02
import ConcreteLll62ReceiptBridge03
import ConcreteLll62ReceiptBridge04
import ConcreteLll62ReceiptBridge05
import ConcreteLll62ReceiptBridge06
import ConcreteLll62ReceiptBridge07
import ConcreteLll62ReceiptBridge08
import ConcreteLll62ReceiptBridge09
import ConcreteLll62InitialCertificate
import ConcreteLll62DecisionTrace
import LllTableComposition62
import LllRawReceiptComposition62

set_option autoImplicit false
set_option maxRecDepth 30000
set_option maxHeartbeats 0

/-! Complete published numerical certificate. Every round, zero
decision, swap and endpoint is checked by the kernel. Structural
composition lifts the result to the actual total source reducer. -/
namespace Cryptopals.ConcreteLll62NumericalCertificate

open LllTableSegments62

private theorem joined1 :
    certificate ConcreteLll62TableBlock000.input 1 (ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records)
      ConcreteLll62TableBlock019.output 15 = true := by
  have boundary : ConcreteLll62TableBlock009.output = ConcreteLll62TableBlock010.input := rfl
  have next := ConcreteLll62TableGroup01.valid
  rw [← boundary] at next
  exact certificate_append ConcreteLll62TableBlock000.input ConcreteLll62TableBlock009.output
    ConcreteLll62TableBlock019.output 1 2 15
    ConcreteLll62TableGroup00.records ConcreteLll62TableGroup01.records ConcreteLll62TableGroup00.valid next

private theorem joined2 :
    certificate ConcreteLll62TableBlock000.input 1 ((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records)
      ConcreteLll62TableBlock029.output 14 = true := by
  have boundary : ConcreteLll62TableBlock019.output = ConcreteLll62TableBlock020.input := rfl
  have next := ConcreteLll62TableGroup02.valid
  rw [← boundary] at next
  exact certificate_append ConcreteLll62TableBlock000.input ConcreteLll62TableBlock019.output
    ConcreteLll62TableBlock029.output 1 15 14
    (ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ConcreteLll62TableGroup02.records joined1 next

private theorem joined3 :
    certificate ConcreteLll62TableBlock000.input 1 (((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records)
      ConcreteLll62TableBlock039.output 9 = true := by
  have boundary : ConcreteLll62TableBlock029.output = ConcreteLll62TableBlock030.input := rfl
  have next := ConcreteLll62TableGroup03.valid
  rw [← boundary] at next
  exact certificate_append ConcreteLll62TableBlock000.input ConcreteLll62TableBlock029.output
    ConcreteLll62TableBlock039.output 1 14 9
    ((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ConcreteLll62TableGroup03.records joined2 next

private theorem joined4 :
    certificate ConcreteLll62TableBlock000.input 1 ((((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ++ ConcreteLll62TableGroup04.records)
      ConcreteLll62TableBlock049.output 3 = true := by
  have boundary : ConcreteLll62TableBlock039.output = ConcreteLll62TableBlock040.input := rfl
  have next := ConcreteLll62TableGroup04.valid
  rw [← boundary] at next
  exact certificate_append ConcreteLll62TableBlock000.input ConcreteLll62TableBlock039.output
    ConcreteLll62TableBlock049.output 1 9 3
    (((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ConcreteLll62TableGroup04.records joined3 next

private theorem joined5 :
    certificate ConcreteLll62TableBlock000.input 1 (((((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ++ ConcreteLll62TableGroup04.records) ++ ConcreteLll62TableGroup05.records)
      ConcreteLll62TableBlock059.output 9 = true := by
  have boundary : ConcreteLll62TableBlock049.output = ConcreteLll62TableBlock050.input := rfl
  have next := ConcreteLll62TableGroup05.valid
  rw [← boundary] at next
  exact certificate_append ConcreteLll62TableBlock000.input ConcreteLll62TableBlock049.output
    ConcreteLll62TableBlock059.output 1 3 9
    ((((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ++ ConcreteLll62TableGroup04.records) ConcreteLll62TableGroup05.records joined4 next

private theorem joined6 :
    certificate ConcreteLll62TableBlock000.input 1 ((((((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ++ ConcreteLll62TableGroup04.records) ++ ConcreteLll62TableGroup05.records) ++ ConcreteLll62TableGroup06.records)
      ConcreteLll62TableBlock069.output 14 = true := by
  have boundary : ConcreteLll62TableBlock059.output = ConcreteLll62TableBlock060.input := rfl
  have next := ConcreteLll62TableGroup06.valid
  rw [← boundary] at next
  exact certificate_append ConcreteLll62TableBlock000.input ConcreteLll62TableBlock059.output
    ConcreteLll62TableBlock069.output 1 9 14
    (((((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ++ ConcreteLll62TableGroup04.records) ++ ConcreteLll62TableGroup05.records) ConcreteLll62TableGroup06.records joined5 next

private theorem joined7 :
    certificate ConcreteLll62TableBlock000.input 1 (((((((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ++ ConcreteLll62TableGroup04.records) ++ ConcreteLll62TableGroup05.records) ++ ConcreteLll62TableGroup06.records) ++ ConcreteLll62TableGroup07.records)
      ConcreteLll62TableBlock079.output 13 = true := by
  have boundary : ConcreteLll62TableBlock069.output = ConcreteLll62TableBlock070.input := rfl
  have next := ConcreteLll62TableGroup07.valid
  rw [← boundary] at next
  exact certificate_append ConcreteLll62TableBlock000.input ConcreteLll62TableBlock069.output
    ConcreteLll62TableBlock079.output 1 14 13
    ((((((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ++ ConcreteLll62TableGroup04.records) ++ ConcreteLll62TableGroup05.records) ++ ConcreteLll62TableGroup06.records) ConcreteLll62TableGroup07.records joined6 next

private theorem joined8 :
    certificate ConcreteLll62TableBlock000.input 1 ((((((((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ++ ConcreteLll62TableGroup04.records) ++ ConcreteLll62TableGroup05.records) ++ ConcreteLll62TableGroup06.records) ++ ConcreteLll62TableGroup07.records) ++ ConcreteLll62TableGroup08.records)
      ConcreteLll62TableBlock089.output 18 = true := by
  have boundary : ConcreteLll62TableBlock079.output = ConcreteLll62TableBlock080.input := rfl
  have next := ConcreteLll62TableGroup08.valid
  rw [← boundary] at next
  exact certificate_append ConcreteLll62TableBlock000.input ConcreteLll62TableBlock079.output
    ConcreteLll62TableBlock089.output 1 13 18
    (((((((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ++ ConcreteLll62TableGroup04.records) ++ ConcreteLll62TableGroup05.records) ++ ConcreteLll62TableGroup06.records) ++ ConcreteLll62TableGroup07.records) ConcreteLll62TableGroup08.records joined7 next

private theorem joined9 :
    certificate ConcreteLll62TableBlock000.input 1 (((((((((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ++ ConcreteLll62TableGroup04.records) ++ ConcreteLll62TableGroup05.records) ++ ConcreteLll62TableGroup06.records) ++ ConcreteLll62TableGroup07.records) ++ ConcreteLll62TableGroup08.records) ++ ConcreteLll62TableGroup09.records)
      ConcreteLll62TableBlock099.output 22 = true := by
  have boundary : ConcreteLll62TableBlock089.output = ConcreteLll62TableBlock090.input := rfl
  have next := ConcreteLll62TableGroup09.valid
  rw [← boundary] at next
  exact certificate_append ConcreteLll62TableBlock000.input ConcreteLll62TableBlock089.output
    ConcreteLll62TableBlock099.output 1 18 22
    ((((((((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ++ ConcreteLll62TableGroup04.records) ++ ConcreteLll62TableGroup05.records) ++ ConcreteLll62TableGroup06.records) ++ ConcreteLll62TableGroup07.records) ++ ConcreteLll62TableGroup08.records) ConcreteLll62TableGroup09.records joined8 next

def records := (((((((((ConcreteLll62TableGroup00.records ++ ConcreteLll62TableGroup01.records) ++ ConcreteLll62TableGroup02.records) ++ ConcreteLll62TableGroup03.records) ++ ConcreteLll62TableGroup04.records) ++ ConcreteLll62TableGroup05.records) ++ ConcreteLll62TableGroup06.records) ++ ConcreteLll62TableGroup07.records) ++ ConcreteLll62TableGroup08.records) ++ ConcreteLll62TableGroup09.records)
def rawSteps := (((((((((ConcreteLll62TableGroup00.rawSteps ++ ConcreteLll62TableGroup01.rawSteps) ++ ConcreteLll62TableGroup02.rawSteps) ++ ConcreteLll62TableGroup03.rawSteps) ++ ConcreteLll62TableGroup04.rawSteps) ++ ConcreteLll62TableGroup05.rawSteps) ++ ConcreteLll62TableGroup06.rawSteps) ++ ConcreteLll62TableGroup07.rawSteps) ++ ConcreteLll62TableGroup08.rawSteps) ++ ConcreteLll62TableGroup09.rawSteps)

theorem valid :
    certificate ConcreteLll62TableBlock000.input 1 records
      ConcreteLll62TableBlock099.output 22 = true := joined9

theorem record_count : records.length = 9966 := by
  simp only [records, List.length_append, ConcreteLll62TableGroup00.record_count, ConcreteLll62TableGroup01.record_count, ConcreteLll62TableGroup02.record_count, ConcreteLll62TableGroup03.record_count, ConcreteLll62TableGroup04.record_count, ConcreteLll62TableGroup05.record_count, ConcreteLll62TableGroup06.record_count, ConcreteLll62TableGroup07.record_count, ConcreteLll62TableGroup08.record_count, ConcreteLll62TableGroup09.record_count]

theorem operation_count : rawSteps.length = 15417 := by
  simp only [rawSteps, List.length_append, ConcreteLll62TableGroup00.operation_count, ConcreteLll62TableGroup01.operation_count, ConcreteLll62TableGroup02.operation_count, ConcreteLll62TableGroup03.operation_count, ConcreteLll62TableGroup04.operation_count, ConcreteLll62TableGroup05.operation_count, ConcreteLll62TableGroup06.operation_count, ConcreteLll62TableGroup07.operation_count, ConcreteLll62TableGroup08.operation_count, ConcreteLll62TableGroup09.operation_count]

theorem emitted_eq :
    (LllTraceVerification62.instructions records).map LllTraceArrayBridge62.raw = rawSteps := by
  simp only [records, rawSteps, LllTableComposition62.raw_append, ConcreteLll62TableGroup00.emitted_eq, ConcreteLll62TableGroup01.emitted_eq, ConcreteLll62TableGroup02.emitted_eq, ConcreteLll62TableGroup03.emitted_eq, ConcreteLll62TableGroup04.emitted_eq, ConcreteLll62TableGroup05.emitted_eq, ConcreteLll62TableGroup06.emitted_eq, ConcreteLll62TableGroup07.emitted_eq, ConcreteLll62TableGroup08.emitted_eq, ConcreteLll62TableGroup09.emitted_eq]

theorem receipt_eq : rawSteps = ConcreteLll62TraceGroup15.allSteps := by
  unfold rawSteps
  rw [ConcreteLll62ReceiptBridge00.receipt_equal, ConcreteLll62ReceiptBridge01.receipt_equal, ConcreteLll62ReceiptBridge02.receipt_equal, ConcreteLll62ReceiptBridge03.receipt_equal, ConcreteLll62ReceiptBridge04.receipt_equal, ConcreteLll62ReceiptBridge05.receipt_equal, ConcreteLll62ReceiptBridge06.receipt_equal, ConcreteLll62ReceiptBridge07.receipt_equal, ConcreteLll62ReceiptBridge08.receipt_equal, ConcreteLll62ReceiptBridge09.receipt_equal]
  simp only [ConcreteLll62ReceiptBridge00.receipt, ConcreteLll62ReceiptBridge01.receipt, ConcreteLll62ReceiptBridge02.receipt, ConcreteLll62ReceiptBridge03.receipt, ConcreteLll62ReceiptBridge04.receipt, ConcreteLll62ReceiptBridge05.receipt, ConcreteLll62ReceiptBridge06.receipt, ConcreteLll62ReceiptBridge07.receipt, ConcreteLll62ReceiptBridge08.receipt, ConcreteLll62ReceiptBridge09.receipt,
    ConcreteLll62TraceGroup00.allSteps, ConcreteLll62TraceGroup01.allSteps, ConcreteLll62TraceGroup02.allSteps, ConcreteLll62TraceGroup03.allSteps, ConcreteLll62TraceGroup04.allSteps, ConcreteLll62TraceGroup05.allSteps, ConcreteLll62TraceGroup06.allSteps, ConcreteLll62TraceGroup07.allSteps, ConcreteLll62TraceGroup08.allSteps, ConcreteLll62TraceGroup09.allSteps, ConcreteLll62TraceGroup10.allSteps, ConcreteLll62TraceGroup11.allSteps, ConcreteLll62TraceGroup12.allSteps, ConcreteLll62TraceGroup13.allSteps, ConcreteLll62TraceGroup14.allSteps, ConcreteLll62TraceGroup15.allSteps,
    List.append_assoc, LllRawReceiptComposition62.split_join]

theorem source_accepts :
    (LllTraceVerification62.check ConcreteLll62ReductionState.initial 1 records).isSome = true :=
  certified_full_source ConcreteLll62ReductionState.initial 1 records
    ConcreteLll62TableBlock000.input ConcreteLll62TableBlock099.output 22
    ConcreteLll62InitialCertificate.source_initial valid (by decide)

theorem source_iteration_count : ConcreteLll62Termination.output.iterations = 9966 := by
  have counted := LllTableComposition62.accepted_iteration_count
    ConcreteLll62ReductionState.initial ConcreteLll62Termination.output.state 1
    ConcreteLll62Termination.output.iterations records
    ConcreteLll62Termination.source_execution source_accepts
  exact counted.trans record_count

theorem matches_receipt : ConcreteLll62DecisionTrace.matchesReceipt records = true := by
  exact Bool.and_eq_true_iff.mpr
    ⟨source_accepts, decide_eq_true (emitted_eq.trans receipt_eq)⟩

theorem source_output : ConcreteLll62Termination.output.state.basis =
    LllArrayLattice62.vectors 22 22 ConcreteLll62TraceStage154.expected :=
  ConcreteLll62DecisionTrace.matching_receipt_output records matches_receipt

theorem source_row_one :
    ConcreteLll62Termination.output.state.basis (1 : Fin 22) =
      ConcreteLll62DirectionObstruction.target :=
  ConcreteLll62DecisionTrace.matching_receipt_witness records matches_receipt

end Cryptopals.ConcreteLll62NumericalCertificate
