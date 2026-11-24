import PaddingSignedOracle48
import PaddingSelectedUnblind48

set_option autoImplicit false

namespace Cryptopals.PaddingEncryptedSelected48
open Cryptopals.PaddingSignedOracle48
open Cryptopals.PaddingSelectedCanonical48
open Cryptopals.PaddingSelectedUnblind48
open Cryptopals.PaddingBlindingSelect48
open Cryptopals.PaddingSelectedFiber48
open Cryptopals.PaddingSampledResume129
open Cryptopals.PaddingAdaptiveResumeJoin129
open Cryptopals.PaddingUnitPermutation48
open Cryptopals.PaddingBlindedHybrid48
open Cryptopals.ModularArithmetic

noncomputable def rsaOracle
    (p q exponent inverseExponent blocks : Nat) :
    Fin (p * q) → Int → Bool :=
  fun target multiplier =>
    encryptedOracle (powMod target.val exponent (p * q)) exponent
      inverseExponent (p * q) (4 * blocks) multiplier

theorem rsa_oracle_eq_ideal
    (p q exponent inverseExponent repetitions blocks : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (inverseRelation : exponent * inverseExponent =
      1 + repetitions * ((p - 1) * (q - 1))) :
    rsaOracle p q exponent inverseExponent blocks =
      idealOracle (4 * blocks) (p * q) := by
  funext target multiplier
  exact encrypted_oracle_eq_ideal p q exponent inverseExponent
    repetitions (4 * blocks) target multiplier primeP primeQ distinct inverseRelation

/-- Selected recovery with the RSA ciphertext query/decrypt predicate. -/
noncomputable def encryptedSelectedReadout
    (message blocks p q exponent inverseExponent space fuel draws : Nat)
    (factorWords : FactorWords (p * q) draws)
    (controllerWords : SourceWords129 (p * q) space) : Option Int := by
  classical
  match firstGoodIndex message (4 * blocks) (p * q) draws factorWords with
  | none => exact none
  | some index =>
      let factor := factorWords index
      let target := multiplyResidue message (p * q) factor
      exact unblindResult
        (hybridReadout129
          (rsaOracle p q exponent inverseExponent blocks target)
          ((4 * blocks : Nat) : Int) (p * q) space fuel controllerWords)
        (Cryptopals.RSA.inverse factor.val (p * q)) ((p * q : Nat) : Int)

theorem encrypted_selected_readout_eq_ideal
    (message blocks p q exponent inverseExponent repetitions space fuel draws : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (inverseRelation : exponent * inverseExponent =
      1 + repetitions * ((p - 1) * (q - 1)))
    (factorWords : FactorWords (p * q) draws)
    (controllerWords : SourceWords129 (p * q) space) :
    encryptedSelectedReadout message blocks p q exponent inverseExponent
      space fuel draws factorWords controllerWords =
    selectedUnblindedReadout message blocks (p * q) space fuel draws
      factorWords controllerWords := by
  have oracleEq := rsa_oracle_eq_ideal p q exponent inverseExponent
    repetitions blocks primeP primeQ distinct inverseRelation
  rw [encryptedSelectedReadout, oracleEq]
  rfl

end Cryptopals.PaddingEncryptedSelected48
