import ConcreteRSA61BsgsBudget
import RSA61PowerBitWork
import EuclidInverseWork

set_option autoImplicit false
set_option Elab.async false

/-! One complete pinned pair of local baby-step/giant-step searches, before
the factor guards and CRT. The bit-position model charges manual modular
power, modular multiply/reduce, inverse, remainder, and a conservative
linear dictionary comparison scan (at most 432 stored 128-bit keys per
lookup). It does not claim the host dictionary uses this implementation. -/
namespace Cryptopals.ConcreteRSA61PinnedLocalWork

open Cryptopals.ConcreteRSA61BsgsBudget
open Cryptopals.EuclideanWorkBound
open Cryptopals.EuclidInverseWork
open Cryptopals.RSA61PowerBitWork
open Cryptopals.RSA61ModMultiplyBitWork

def allFactors : List Nat := factorsP ++ factorsQ

def giantVisits : Nat :=
  (allFactors.map fun factor => width factor + 1).sum

theorem exact_source_shape :
    allFactors.length = 19 ∧
    giantVisits = 4070 ∧
    ∀ factor ∈ allFactors, factor < 2 ^ 18 ∧ width factor ≤ 432 := by
  decide +kernel

theorem inverse_price_le_128 (value modulus : Nat)
    (positive : 0 < modulus) (valueBound : value ≤ modulus)
    (modulusBound : modulus < 2 ^ 128) :
    wrapperCost value modulus ≤ 102049197 := by
  have generic := wrapper_cost_bound value modulus 128
    positive valueBound modulusBound
  have numeric : inverseBudget 128 = 102049197 := by
    decide +kernel
  exact generic.trans_eq numeric

def localCost : Nat :=
  (powerBudget factorsP + powerBudget factorsQ + 2) * 128100000 +
  (loopBudget factorsP + loopBudget factorsQ) * 279554 +
  allFactors.length * 102049197 +
  (loopBudget factorsP + loopBudget factorsQ) * (432 * 128) +
  giantVisits * 66049

theorem local_cost_le : localCost ≤ 534000000000 := by
  have powers := exact_power_budget
  have loops := exact_loop_budget
  have shape := exact_source_shape
  dsimp only [localCost]
  omega

theorem two_solve_local_cost_le : 2 * localCost ≤ 1068000000000 := by
  have one := local_cost_le
  omega

end Cryptopals.ConcreteRSA61PinnedLocalWork
