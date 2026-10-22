import PaddingOracleTrace47
import PrattPadding47
import RSAProductPrime
import RSACrtManual

/-!
The fixture factors are proved prime by recursive Lucas certificates. This
module connects the public ciphertext multiplication used at each oracle call
to the precise residue tested by the mathematical prefix oracle, for every
nonnegative multiplier. No fixture-wide private RSA replay is needed.
-/

namespace Cryptopals.PaddingOracleRsa47

open Cryptopals.ModularArithmetic
open Cryptopals.PaddingIntervals
open Cryptopals.SimplePaddingOracle
open Cryptopals.PrattPadding47
open Cryptopals.PaddingOracleSourceTrace
open Cryptopals.PaddingOracleTrace47

theorem fixture_factors_prime : fixtureP.Prime ∧ fixtureQ.Prime := by
  exact ⟨prime_294907932490822037130105246899948425301,
    prime_255850293209732429486113666642217348801⟩

theorem fixture_exponent_relation :
    3 * fixtureD = 1 + ((3 * fixtureD) / ((fixtureP - 1) * (fixtureQ - 1))) *
      ((fixtureP - 1) * (fixtureQ - 1)) := by
  decide +kernel

theorem fixture_roundtrip (message : Nat) (hInside : message < fixtureN) :
    powMod (powMod message 3 fixtureN) fixtureD fixtureN = message := by
  have h := Cryptopals.RSA.rsa_all_residues fixtureP fixtureQ 3 fixtureD
    ((3 * fixtureD) / ((fixtureP - 1) * (fixtureQ - 1))) message
    fixture_factors_prime.1 fixture_factors_prime.2
    (by decide +kernel) (by simpa only [fixture_modulus] using hInside)
    fixture_exponent_relation
  simpa only [fixture_modulus] using h

theorem multiplied_ciphertext_decrypts (message multiplier : Nat) :
    powMod (powMod message 3 fixtureN * powMod multiplier 3 fixtureN % fixtureN)
      fixtureD fixtureN = message * multiplier % fixtureN := by
  have hN : 0 < fixtureN := by decide +kernel
  have hProduct := product_power message multiplier 3 fixtureN
  have hReduced := reduced_base (message * multiplier) 3 fixtureN
  rw [← hProduct, ← hReduced]
  exact fixture_roundtrip _ (Nat.mod_lt _ hN)

def RsaOracle (message multiplier : Nat) : Prop :=
  PrefixAccepted
    (powMod (powMod message 3 fixtureN * powMod multiplier 3 fixtureN % fixtureN)
      fixtureD fixtureN : Int) (fixtureN : Int) (fixtureB : Int)

theorem rsa_oracle_equiv (message : Nat) (multiplier : Int) (hMultiplier : 0 ≤ multiplier) :
    RsaOracle message multiplier.toNat ↔
      PrefixAccepted ((message : Int) * multiplier) (fixtureN : Int) (fixtureB : Int) := by
  have hPlain := multiplied_ciphertext_decrypts message multiplier.toNat
  have hCast : (((message * multiplier.toNat) % fixtureN : Nat) : Int) =
      ((message : Int) * multiplier) % (fixtureN : Int) := by
    rw [Int.natCast_emod, Int.natCast_mul, Int.toNat_of_nonneg hMultiplier]
  unfold RsaOracle PrefixAccepted
  rw [hPlain, hCast]
  simp only [Int.emod_emod]

theorem fixture_crt_private_matches_powMod (ciphertext : Nat) :
    Cryptopals.RSACrtManual.privateCRT fixtureP fixtureQ fixtureD ciphertext =
      powMod ciphertext fixtureD fixtureN := by
  have h := Cryptopals.RSACrtManual.privateCRT_eq_powMod fixtureP fixtureQ fixtureD ciphertext
    fixture_factors_prime.1 fixture_factors_prime.2 (by decide +kernel)
    (by decide +kernel) (by decide +kernel)
  simpa only [fixture_modulus] using h

def CrtOracle (message multiplier : Nat) : Prop :=
  PrefixAccepted
    (Cryptopals.RSACrtManual.privateCRT fixtureP fixtureQ fixtureD
      (powMod message 3 fixtureN * powMod multiplier 3 fixtureN % fixtureN) : Int)
    (fixtureN : Int) (fixtureB : Int)

theorem crt_oracle_equiv (message : Nat) (multiplier : Int) (hMultiplier : 0 ≤ multiplier) :
    CrtOracle message multiplier.toNat ↔
      PrefixAccepted ((message : Int) * multiplier) (fixtureN : Int) (fixtureB : Int) := by
  unfold CrtOracle
  rw [fixture_crt_private_matches_powMod]
  exact rsa_oracle_equiv message multiplier hMultiplier

/-- All multiplier values in the source's recorded search windows are
    nonnegative. This is checked over the finite trace, not assumed. -/
theorem fixture_band_starts_nonnegative :
    ∀ step ∈ steps, ∀ band ∈ step.bands, 0 ≤ band.first := by
  intro step hStep band hBand
  exact of_decide_eq_true
    ((List.all_eq_true.mp ((List.all_eq_true.mp fixture_positive_bands) step hStep)) band hBand)

/-- The full attacker run against the actual signed CRT private transform:
    81,474 real oracle decisions, all three Step 2 search branches and 223
    exact refinements. The known plaintext appears only in this verifier. -/
theorem fixture_real_oracle_execution :
    SourceExecution (fun multiplier => CrtOracle fixturePlaintext multiplier.toNat)
      fixtureN fixtureB final initial steps := by
  apply source_execution_transport_nonnegative
    (fun multiplier => PrefixAccepted (fixturePlaintext * multiplier) fixtureN fixtureB)
    (fun multiplier => CrtOracle fixturePlaintext multiplier.toNat)
    fixtureN fixtureB final initial steps
  · intro multiplier hPositive
    exact (crt_oracle_equiv fixturePlaintext multiplier hPositive).symm
  · exact fixture_band_starts_nonnegative
  · exact fixture_source_execution

theorem fixture_attack_completes :
    SourceExecution (fun multiplier => CrtOracle fixturePlaintext multiplier.toNat)
      fixtureN fixtureB final initial steps ∧
    final.intervals = [((fixturePlaintext : Int), (fixturePlaintext : Int))] ∧
    final.queries = 81474 ∧ final.queries < 2000000 ∧
    steps.length = 223 ∧ final.maximum = 2 := by
  exact ⟨fixture_real_oracle_execution, fixture_final_singleton,
    by decide +kernel, fixture_within_budget, fixture_rounds_and_intervals⟩

end Cryptopals.PaddingOracleRsa47
