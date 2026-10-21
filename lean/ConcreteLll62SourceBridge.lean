import ConcreteBiasedECDSA62
import ConcreteLll62TraceStage00

/-! Identify the LLL receipt's first 22-by-22 matrix with the Challenge 62
host's twenty diagonal rows and its two hidden-number rows. -/
namespace Cryptopals.ConcreteLll62SourceBridge

def hostCell (row column : Fin 22) : Int :=
  if row.val < 20 then
    if row.val = column.val then
      ConcreteBiasedECDSA62.q * ConcreteBiasedECDSA62.scale
    else 0
  else if row.val = 20 then
    if h : column.val < 20 then
      ConcreteBiasedECDSA62.t ⟨column.val, h⟩ * ConcreteBiasedECDSA62.scale
    else if column.val = 20 then 1 else 0
  else
    if h : column.val < 20 then
      ConcreteBiasedECDSA62.u ⟨column.val, h⟩ * ConcreteBiasedECDSA62.scale
    else if column.val = 21 then ConcreteBiasedECDSA62.q else 0

def hostBasis : Array (Array Int) :=
  Array.ofFn fun row : Fin 22 =>
    Array.ofFn fun column : Fin 22 => hostCell row column

theorem receipt_input_eq_host_basis :
    ConcreteLll62TraceStage00.input = hostBasis := by
  decide +kernel

end Cryptopals.ConcreteLll62SourceBridge
