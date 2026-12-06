import ConcreteECDSA61ManualInverses
import EuclidInverseWork

set_option autoImplicit false
set_option Elab.async false

/-! All six handwritten extended-Euclid calls in the fixed ECDSA
signing/construction/verification call tree: nonce once, signature `s`
four times, and the changed-generator coefficient once. The declaration
counts source calls, while the proven charge prices each manual loop. -/
namespace Cryptopals.ConcreteECDSA61InverseWork

open Cryptopals.ConcreteDuplicateECDSA61Arithmetic
open Cryptopals.EuclidInverseWork

private theorem each_inverse_work (value : Nat)
    (bounded : value ≤ order) :
    wrapperCost value order ≤ 102049197 := by
  have work := wrapper_cost_bound value order 128
    (by decide) bounded (by decide)
  have numeric : inverseBudget 128 = 102049197 := by
    decide +kernel
  exact work.trans_eq numeric

theorem six_inverse_work_le :
    wrapperCost nonce order + 4 * wrapperCost s order +
      wrapperCost coefficient order ≤ 612295182 := by
  have nonceWork := each_inverse_work nonce (by decide)
  have sWork := each_inverse_work s (by decide)
  have coefficientWork := each_inverse_work coefficient (by decide)
  omega

end Cryptopals.ConcreteECDSA61InverseWork