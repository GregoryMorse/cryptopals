import PaddingPublicFactorSelection48
import PaddingPublicEarlySelectedAll48
import PaddingSignedOracle48

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 4096

/-! A public-input route for the selected-factor result. The original
result theorem indexes the first good factor by the plaintext; this route
uses only the ciphertext and an observed prefix callback. -/
namespace Cryptopals.PaddingPublicSelectedRoute48

open PaddingPublicFactorSelection48 PaddingPublicEarlySelectedAll48
open PaddingPublicEarlySelectedRecovery48 PaddingPublicEarlyHybrid129
open PaddingPublicEarlyAllResidues48 PaddingBlindingSelect48
open PaddingSelectedCanonical48 PaddingSelectedUnblind48
open PaddingUnitPermutation48 PaddingNonunitRecovery48
open PaddingOracleHistory PaddingSourceController PaddingSampledResume129
open PaddingPublicEarlyController47 PaddingSampledIntervals47
open PaddingSelectedFiber48 PaddingBlindedHybrid48
open PaddingSecurityBudget47
open PaddingSignedOracle48 PaddingIntervals
open PaddingJointSource48 ModularArithmetic RSA

def maskedOracle (prefixOracle : Nat → Bool)
    (ciphertext exponent modulus : Nat) : Int → Bool :=
  fun multiplier =>
    prefixOracle (publicMaskedCiphertext ciphertext
      (multiplier % (modulus : Int)).toNat exponent modulus)

theorem masked_honest_oracle_eq_ideal
    (message exponent inverseExponent p q bound : Nat)
    (factor : Fin (p * q))
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)]) :
    maskedOracle (decryptionPrefixOracle p q exponent inverseExponent bound)
      (publicMaskedCiphertext (powMod message exponent (p * q))
        factor.val exponent (p * q)) exponent (p * q) =
      idealOracle bound (p * q)
        (multiplyResidue message (p * q) factor) := by
  classical
  let modulus := p * q
  let target := multiplyResidue message modulus factor
  have positive : 0 < modulus := Nat.mul_pos hp.pos hq.pos
  have firstMasked :
      publicMaskedCiphertext (powMod message exponent modulus)
        factor.val exponent modulus = powMod target.val exponent modulus := by
    simpa only [target, multiplyResidue] using
      (public_masked_ciphertext_eq_power message factor.val exponent modulus)
  funext multiplier
  let residue := (multiplier % (modulus : Int)).toNat
  let next : Fin modulus :=
    ⟨target.val * residue % modulus, Nat.mod_lt _ positive⟩
  have secondMasked :
      publicMaskedCiphertext
        (publicMaskedCiphertext (powMod message exponent modulus)
          factor.val exponent modulus) residue exponent modulus =
        powMod next.val exponent modulus := by
    rw [firstMasked]
    simpa only [next] using
      (public_masked_ciphertext_eq_power target.val residue exponent modulus)
  have observed := decryption_prefix_honest p q exponent inverseExponent
    bound hp hq different exponentPositive inversePositive key next
  have signed := signed_multiplier_residue target.val modulus multiplier positive
  have nonnegative :
      0 ≤ ((target.val : Int) * multiplier) % (modulus : Int) := by
    exact Int.emod_nonneg _ (by exact_mod_cast (Nat.ne_of_gt positive))
  have sameValue :
      ((target.val : Int) * multiplier) % (modulus : Int) =
        (next.val : Int) := by
    have casted := congrArg (fun value : Nat => (value : Int)) signed
    simpa only [Int.toNat_of_nonneg nonnegative, next] using casted
  have sameInterval :
      (2 * bound ≤ next.val ∧ next.val < 3 * bound) ↔
        PrefixAccepted ((target.val : Int) * multiplier)
          (modulus : Int) (bound : Int) := by
    unfold PrefixAccepted
    rw [sameValue]
    exact_mod_cast Iff.rfl
  change decryptionPrefixOracle p q exponent inverseExponent bound
      (publicMaskedCiphertext
        (publicMaskedCiphertext (powMod message exponent modulus)
          factor.val exponent modulus) residue exponent modulus) =
      decide (PrefixAccepted ((target.val : Int) * multiplier)
        (modulus : Int) (bound : Int))
  rw [secondMasked, observed]
  exact Bool.decide_congr sameInterval

def publicHybridReadout129 (prefixOracle : Nat → Bool)
    (ciphertext exponent modulus : Nat) (b : Int)
    (space fuel : Nat) (words : SourceWords129 modulus space) : Option Int :=
  let oracle := maskedOracle prefixOracle ciphertext exponent modulus
  let result := runPublic oracle modulus exponent ciphertext b
    (initialState b 0) fuel
  match result.answer with
  | some value => some value
  | none =>
      ((replay oracle modulus b
        (sourceObservations129 modulus space words) result.state.intervals).head?).map
        Prod.fst

theorem public_hybrid_eq_early
    (prefixOracle : Nat → Bool) (ciphertext exponent p q : Nat)
    (b : Int) (space fuel : Nat)
    (oracle : Int → Bool)
    (words : SourceWords129 (p * q) space)
    (oracleEq : maskedOracle prefixOracle ciphertext exponent (p * q) =
      oracle) :
    publicHybridReadout129 prefixOracle ciphertext exponent (p * q)
      b space fuel words =
      earlyHybridReadout129 oracle p q exponent ciphertext b space fuel words := by
  simp only [publicHybridReadout129, earlyHybridReadout129, oracleEq]
  rfl

/-- No plaintext enters this source-shaped route. The secret appears only
in its later correctness theorem. -/
def publicSelectedReadout
    (ciphertext exponent modulus blocks space fuel draws : Nat)
    (prefixOracle : Nat → Bool)
    (factorWords : FactorWords modulus draws)
    (controllerWords : SourceWords129 modulus space) : Option Int := by
  exact if Nat.Coprime ciphertext modulus then
    match firstObservableGoodIndex ciphertext exponent modulus
      (4 * blocks) draws prefixOracle factorWords with
    | none => none
    | some index =>
        let factor := factorWords index
        let masked := publicMaskedCiphertext ciphertext factor.val
          exponent modulus
        unblindResult
          (publicHybridReadout129 prefixOracle masked exponent modulus
            ((4 * blocks : Nat) : Int) space fuel controllerWords)
          (inverse factor.val modulus) (modulus : Int)
  else some (recoverNonunit ciphertext exponent modulus : Int)

theorem public_selected_eq_mathematical
    (message exponent p q blocks space fuel draws : Nat)
    (prefixOracle : Nat → Bool)
    (factorWords : FactorWords (p * q) draws)
    (controllerWords : SourceWords129 (p * q) space)
    (selectorEq :
      firstObservableGoodIndex (powMod message exponent (p * q))
        exponent (p * q) (4 * blocks) draws prefixOracle factorWords =
      firstGoodIndex message (4 * blocks) (p * q) draws factorWords)
    (oracleEq : ∀ factor : Fin (p * q),
      maskedOracle prefixOracle
        (publicMaskedCiphertext (powMod message exponent (p * q))
          factor.val exponent (p * q)) exponent (p * q) =
        idealOracle (4 * blocks) (p * q)
          (multiplyResidue message (p * q) factor)) :
    publicSelectedReadout (powMod message exponent (p * q)) exponent
      (p * q) blocks space fuel draws prefixOracle factorWords controllerWords =
      earlySelectedAllReadout message exponent p q blocks space fuel draws
        factorWords controllerWords := by
  classical
  unfold publicSelectedReadout earlySelectedAllReadout
  rw [selectorEq]
  by_cases unit : Nat.Coprime (powMod message exponent (p * q)) (p * q)
  · cases selected : firstGoodIndex message (4 * blocks) (p * q)
        draws factorWords with
    | none =>
        simp only [ite_eq_left unit]
        simp [selectedEarlyReadout, selected]
    | some index =>
        have joined := congrArg
          (fun result : Option Int =>
            unblindResult result (inverse (factorWords index).val (p * q))
              (p * q : Int))
          (public_hybrid_eq_early prefixOracle
            (publicMaskedCiphertext (powMod message exponent (p * q))
              (factorWords index).val exponent (p * q)) exponent p q
            ((4 * blocks : Nat) : Int) space fuel
            (idealOracle (4 * blocks) (p * q)
              (multiplyResidue message (p * q) (factorWords index)))
            controllerWords
            (oracleEq (factorWords index)))
        simp only [ite_eq_left unit]
        simpa [selectedEarlyReadout, selected] using joined
  · simp [unit]

/-- The private exponent belongs to the modeled service, not to the public
    client. On an honest two-prime key, the public selector and callback match
    the mathematical selected-factor route for every source table. -/
theorem public_selected_eq_early_honest
    (message exponent inverseExponent p q blocks space fuel draws : Nat)
    (factorWords : FactorWords (p * q) draws)
    (controllerWords : SourceWords129 (p * q) space)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)]) :
    publicSelectedReadout (powMod message exponent (p * q)) exponent
      (p * q) blocks space fuel draws
      (decryptionPrefixOracle p q exponent inverseExponent (4 * blocks))
      factorWords controllerWords =
      earlySelectedAllReadout message exponent p q blocks space fuel draws
        factorWords controllerWords := by
  apply public_selected_eq_mathematical
  · exact first_public_service_factor_eq_hidden message p q exponent
      inverseExponent (4 * blocks) draws factorWords hp hq different
      exponentPositive inversePositive key
  · intro factor
    exact masked_honest_oracle_eq_ideal message exponent inverseExponent
      p q (4 * blocks) factor hp hq different exponentPositive
      inversePositive key

/-- The complete finite-source result and count transfer to a readout whose
    executable inputs are public ciphertext, exponent, modulus, prefix
    callback and source words. The exhaustive fallback cost is unchanged. -/
theorem public_selected_result_budget_128
    (message exponent inverseExponent p q blocks space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent)
    (positiveInverse : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (inside : message < p * q)
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (blocksPositive : 0 < blocks)
    (wide : 6 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks))
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q)) :
    (earlySelectedWholeSourceBad message exponent p q blocks space fuel).card *
      2 ^ 128 ≤
      (p * q) ^ (129 * 262144) *
        space ^ (recoveryTrialsFor 130 (p * q) *
          samplerAttemptsFor 130 (recoveryTrialsFor 130 (p * q))) ∧
    ∀ (factorWords : FactorWords (p * q) (129 * 262144))
      (controllerWords : SourceWords129 (p * q) space),
      (factorWords, controllerWords) ∉
        earlySelectedWholeSourceBad message exponent p q blocks space fuel →
      publicSelectedReadout (powMod message exponent (p * q)) exponent
        (p * q) blocks space fuel (129 * 262144)
        (decryptionPrefixOracle p q exponent inverseExponent (4 * blocks))
        factorWords controllerWords = some (message : Int) := by
  obtain ⟨count, recovery⟩ := early_selected_all_result_budget_128
    message exponent inverseExponent p q blocks space fuel primeP primeQ
    distinct positiveExponent positiveInverse key inside largePeriod
    coprimeExponent blocksPositive wide byteWidth within half
  refine ⟨count, ?_⟩
  intro factorWords controllerWords good
  rw [public_selected_eq_early_honest message exponent inverseExponent
    p q blocks space fuel (129 * 262144) factorWords controllerWords
    primeP primeQ distinct positiveExponent positiveInverse key]
  exact recovery factorWords controllerWords good

end Cryptopals.PaddingPublicSelectedRoute48
