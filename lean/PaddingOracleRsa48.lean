import PaddingOracleTrace48
import RSACrtManual
import PrattPadding48Q
import PrattPadding48P

/-!
The complete 768-bit challenge source bridge. The trace and both fixture-prime
certificates are kernel-checked. The original OpenSSL P remains in the
reference fixture; this teaching fixture has a recursively certified P.
-/

namespace Cryptopals.PaddingOracleRsa48

open Cryptopals.ModularArithmetic
open Cryptopals.PaddingIntervals
open Cryptopals.CompletePaddingOracle
open Cryptopals.PaddingOracleTrace48
open Cryptopals.PaddingOracleSourceTrace
open Cryptopals.RSABroadcast

theorem concrete_p_prime : concreteP.Prime := by
  simpa only [concreteP] using Cryptopals.PrattPadding48P.certified_p_prime

theorem concrete_q_prime : concreteQ.Prime := by
  simpa only [concreteQ] using Cryptopals.PrattPadding48.prime_31398202075621054360074876090066442089600752363182688065001718048663605085634607335936510324350502612130726013844079

theorem concrete_exponent_relation :
    3 * concreteD = 1 + ((3 * concreteD) / ((concreteP - 1) * (concreteQ - 1))) *
      ((concreteP - 1) * (concreteQ - 1)) := by
  decide +kernel

theorem concrete_roundtrip (hP : concreteP.Prime) (hQ : concreteQ.Prime)
    (message : Nat) (hInside : message < concreteN) :
    powMod (powMod message 3 concreteN) concreteD concreteN = message := by
  have h := Cryptopals.RSA.rsa_all_residues concreteP concreteQ 3 concreteD
    ((3 * concreteD) / ((concreteP - 1) * (concreteQ - 1))) message
    hP hQ (by decide +kernel) (by simpa only [concrete_modulus] using hInside)
    concrete_exponent_relation
  simpa only [concrete_modulus] using h

theorem multiplied_ciphertext_decrypts (hP : concreteP.Prime) (hQ : concreteQ.Prime)
    (message multiplier : Nat) :
    powMod (powMod message 3 concreteN * powMod multiplier 3 concreteN % concreteN)
      concreteD concreteN = message * multiplier % concreteN := by
  have hN : 0 < concreteN := by decide +kernel
  have hProduct := product_power message multiplier 3 concreteN
  have hReduced := reduced_base (message * multiplier) 3 concreteN
  rw [← hProduct, ← hReduced]
  exact concrete_roundtrip hP hQ _ (Nat.mod_lt _ hN)

theorem concrete_crt_private_matches_powMod (hP : concreteP.Prime) (hQ : concreteQ.Prime)
    (ciphertext : Nat) :
    Cryptopals.RSACrtManual.privateCRT concreteP concreteQ concreteD ciphertext =
      powMod ciphertext concreteD concreteN := by
  have h := Cryptopals.RSACrtManual.privateCRT_eq_powMod concreteP concreteQ concreteD ciphertext
    hP hQ (by decide +kernel) (by decide +kernel) (by decide +kernel)
  simpa only [concrete_modulus] using h

def CrtOracle (multiplier : Nat) : Prop :=
  PrefixAccepted
    (Cryptopals.RSACrtManual.privateCRT concreteP concreteQ concreteD
      ((concreteCiphertext * powMod 3 3 concreteN % concreteN) *
        powMod multiplier 3 concreteN % concreteN) : Int)
    (concreteN : Int) (concreteB : Int)

theorem crt_oracle_equiv (hP : concreteP.Prime) (hQ : concreteQ.Prime)
    (multiplier : Int) (hMultiplier : 0 ≤ multiplier) :
    CrtOracle multiplier.toNat ↔
      PrefixAccepted ((concreteConforming : Int) * multiplier)
        (concreteN : Int) (concreteB : Int) := by
  have hBlinded : concreteCiphertext * powMod 3 3 concreteN % concreteN =
      powMod concreteConforming 3 concreteN := by
    rw [← concrete_encryption, ← product_power, ← concrete_blinding]
    exact (reduced_base (concretePlaintext * 3) 3 concreteN).symm
  have hPlain := multiplied_ciphertext_decrypts hP hQ concreteConforming multiplier.toNat
  have hCast : (((concreteConforming * multiplier.toNat) % concreteN : Nat) : Int) =
      (concreteConforming * multiplier) % (concreteN : Int) := by
    rw [Int.natCast_emod, Int.natCast_mul, Int.toNat_of_nonneg hMultiplier]
  unfold CrtOracle PrefixAccepted
  rw [concrete_crt_private_matches_powMod hP hQ, hBlinded, hPlain, hCast]
  simp only [Int.emod_emod]

theorem fixture_band_starts_nonnegative :
    ∀ step ∈ steps, ∀ band ∈ step.bands, 0 ≤ band.first := by
  intro step hStep band hBand
  exact of_decide_eq_true
    ((List.all_eq_true.mp ((List.all_eq_true.mp fixture_positive_bands) step hStep)) band hBand)

theorem fixture_real_oracle_execution (hP : concreteP.Prime) (hQ : concreteQ.Prime) :
    SourceExecution (fun multiplier => CrtOracle multiplier.toNat)
      concreteN concreteB final initial steps := by
  apply source_execution_transport_nonnegative
    (fun multiplier => PrefixAccepted (concreteConforming * multiplier) concreteN concreteB)
    (fun multiplier => CrtOracle multiplier.toNat)
    concreteN concreteB final initial steps
  · intro multiplier hPositive
    exact (crt_oracle_equiv hP hQ multiplier hPositive).symm
  · exact fixture_band_starts_nonnegative
  · exact fixture_source_execution

theorem fixture_unblinds :
    concreteConforming * inverseNat 3 concreteN % concreteN = concretePlaintext := by
  rw [← concrete_blinding]
  have hUnit : 3 * inverseNat 3 concreteN % concreteN = 1 :=
    inverse_nat_correct 3 concreteN (by decide +kernel) (by decide +kernel)
  rw [Cryptopals.RSABlinding.inverse_unblinds _ _ _ _ hUnit]
  exact Nat.mod_eq_of_lt (by decide +kernel)

theorem fixture_attack_completes (hP : concreteP.Prime) (hQ : concreteQ.Prime) :
    SourceExecution (fun multiplier => CrtOracle multiplier.toNat)
      concreteN concreteB final initial steps ∧
    final.intervals = [((concreteConforming : Int), (concreteConforming : Int))] ∧
    concreteConforming * inverseNat 3 concreteN % concreteN = concretePlaintext ∧
    final.queries = 124074 ∧ final.queries < 2000000 ∧
    steps.length = 737 ∧ final.maximum = 3 := by
  exact ⟨fixture_real_oracle_execution hP hQ, fixture_final_singleton,
    fixture_unblinds, by decide +kernel, fixture_within_budget,
    fixture_rounds_and_intervals⟩

theorem fixture_attack_completes_certified :
    SourceExecution (fun multiplier => CrtOracle multiplier.toNat)
      concreteN concreteB final initial steps ∧
    final.intervals = [((concreteConforming : Int), (concreteConforming : Int))] ∧
    concreteConforming * inverseNat 3 concreteN % concreteN = concretePlaintext ∧
    final.queries = 124074 ∧ final.queries < 2000000 ∧
    steps.length = 737 ∧ final.maximum = 3 :=
  fixture_attack_completes concrete_p_prime concrete_q_prime

end Cryptopals.PaddingOracleRsa48
