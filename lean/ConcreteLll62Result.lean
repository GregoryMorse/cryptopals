import ConcreteLll62TraceGroup15
import ConcreteLll62SourceBridge

/-! The fixed Challenge 62 LLL operation receipt reaches its exact hidden-
number witness, starting from the host-shaped 22-by-22 basis. -/
namespace Cryptopals.ConcreteLll62Result

open Cryptopals.LllRowReplay62

def witnessRow : Array Int :=
  Array.ofFn fun column : Fin 22 =>
    if h : column.val < 20 then
      -(ConcreteBiasedECDSA62.bias ⟨column.val, h⟩ *
        ConcreteBiasedECDSA62.scale)
    else if column.val = 20 then -ConcreteBiasedECDSA62.d
    else ConcreteBiasedECDSA62.q

theorem receipt_operations_valid :
    ConcreteLll62TraceGroup15.allSteps.all (validStep 22) = true :=
  ConcreteLll62TraceGroup15.allSteps_valid

theorem receipt_witness_row :
    (replay ConcreteLll62TraceStage00.input
      ConcreteLll62TraceGroup15.allSteps)[1]! = witnessRow := by
  rw [ConcreteLll62TraceGroup15.correct]
  decide +kernel

theorem host_basis_replay_witness_row :
    (replay ConcreteLll62SourceBridge.hostBasis
      ConcreteLll62TraceGroup15.allSteps)[1]! = witnessRow := by
  rw [← ConcreteLll62SourceBridge.receipt_input_eq_host_basis]
  exact receipt_witness_row

theorem recovered_private_key :
    -(((replay ConcreteLll62SourceBridge.hostBasis
      ConcreteLll62TraceGroup15.allSteps)[1]!)[20]!) =
        ConcreteBiasedECDSA62.d := by
  rw [host_basis_replay_witness_row]
  decide +kernel

end Cryptopals.ConcreteLll62Result
