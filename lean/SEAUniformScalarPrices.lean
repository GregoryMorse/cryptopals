import SEAFieldInverseWork
import SEACrtSignedWork

set_option autoImplicit false
set_option Elab.async false

/-! Explicit width-only prices for the actual signed normalization,
manual Euclid inverse and CRT schedules. These monotone envelopes do not
assume successful inversion or a favorable residue. -/
namespace Cryptopals.SEAUniformScalarPrices

def normalizePrice (modulusBits inputBits : Nat) : Nat :=
  3*(2*(inputBits+modulusBits+1)+1)^2+5

def inversePrice (modulusBits inputBits : Nat) : Nat :=
  2*(2*(modulusBits+1)+1)^2+normalizePrice modulusBits inputBits+
    EuclidInverseWork.budget modulusBits+normalizePrice modulusBits modulusBits+12

def crtStepPrice (modulusBits inputBits : Nat) : Nat :=
  inversePrice modulusBits inputBits+SEACrtStepWork.arithmeticBudget inputBits+3

def signedSinglePrice (modulusBits inputBits : Nat) : Nat :=
  2*(2*inputBits+1)^2+inversePrice modulusBits (2*inputBits)+
    SEACrtStepWork.arithmeticBudget inputBits+SEACrtSignedWork.finishBudget inputBits+8

def signedPrice (modulusBits inputBits count : Nat) : Nat := count*(signedSinglePrice modulusBits inputBits+7)+1

theorem normalize_budget (modulus inputBits width room : Nat) (modulusWidth : modulus.size ≤ width) (inputWidth : inputBits ≤ room) :
    SEAFieldScalarWork.normalizeBudget modulus inputBits ≤ normalizePrice width room := by
  unfold SEAFieldScalarWork.normalizeBudget normalizePrice
  gcongr

theorem inverse_budget (modulus inputBits width room : Nat) (modulusWidth : modulus.size ≤ width) (inputWidth : inputBits ≤ room) :
    SEAFieldInverseWork.budget modulus inputBits ≤ inversePrice width room := by
  unfold SEAFieldInverseWork.budget inversePrice SEAFieldScalarWork.normalizeBudget normalizePrice
    EuclidInverseWork.budget EuclidInverseWork.roundBudget
  gcongr

theorem step_budget (ell inputBits width room : Nat) (ellWidth : ell.size ≤ width) (inputWidth : inputBits ≤ room) :
    SEACrtStepWork.budget ell inputBits ≤ crtStepPrice width room := by
  have inverse := inverse_budget ell inputBits width room ellWidth inputWidth
  unfold SEACrtStepWork.budget crtStepPrice SEACrtStepWork.arithmeticBudget
  gcongr

theorem signed_single_budget (ell inputBits width room : Nat) (ellWidth : ell.size ≤ width) (inputWidth : inputBits ≤ room) :
    SEACrtSignedWork.singleBudget ell inputBits ≤ signedSinglePrice width room := by
  have inverse := inverse_budget ell (2*inputBits) width (2*room) ellWidth (Nat.mul_le_mul_left _ inputWidth)
  unfold SEACrtSignedWork.singleBudget signedSinglePrice SEACrtStepWork.arithmeticBudget SEACrtSignedWork.finishBudget
  gcongr

theorem signed_budget (ell inputBits count width room capacity : Nat)
    (ellWidth : ell.size ≤ width) (inputWidth : inputBits ≤ room) (countBound : count ≤ capacity) :
    SEACrtSignedWork.budget ell inputBits count ≤ signedPrice width room capacity := by
  have single := signed_single_budget ell inputBits width room ellWidth inputWidth
  unfold SEACrtSignedWork.budget signedPrice
  gcongr

end Cryptopals.SEAUniformScalarPrices
