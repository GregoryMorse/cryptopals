import GroupEntry

set_option autoImplicit false

/-! Complete pointwise failure events for 33-35. Agreement does not need
primality or a distribution on exponents. Single-value public readout uses
two observations for the same generator; one-sided negotiation instead has
the complete at-most-two candidate claim stated separately. -/
namespace Cryptopals.GroupFailureLedger
open ModularArithmetic GroupEntry

theorem counted_exchange_values (modulus generator alice bob : Nat) :
    (countedPower generator alice modulus).1 = (exchange modulus generator alice bob).alicePublic ∧
    (countedPower generator bob modulus).1 = (exchange modulus generator alice bob).bobPublic ∧
    (countedPower (DiffieHellman.publicValue modulus generator bob) alice modulus).1 =
      (exchange modulus generator alice bob).aliceShared ∧
    (countedPower (DiffieHellman.publicValue modulus generator alice) bob modulus).1 =
      (exchange modulus generator alice bob).bobShared := by
  simp only [counted_value, exchange, DiffieHellman.publicValue, DiffieHellman.shared, and_self]

def Bad33 (modulus generator alice bob : Nat) : Prop :=
  (exchange modulus generator alice bob).aliceShared ≠ (exchange modulus generator alice bob).bobShared ∨
    ¬((countedPower generator alice modulus).1 = (exchange modulus generator alice bob).alicePublic ∧
      (countedPower generator bob modulus).1 = (exchange modulus generator alice bob).bobPublic ∧
      (countedPower (DiffieHellman.publicValue modulus generator bob) alice modulus).1 =
        (exchange modulus generator alice bob).aliceShared ∧
      (countedPower (DiffieHellman.publicValue modulus generator alice) bob modulus).1 =
        (exchange modulus generator alice bob).bobShared) ∨
    ¬exchangeWork modulus generator alice bob ≤ 4 * (alice.log2 + bob.log2 + 2) ∨
    ¬(exchange modulus generator alice bob).alicePublic < modulus ∨
    ¬(exchange modulus generator alice bob).bobPublic < modulus

theorem no_bad_33 (modulus generator alice bob : Nat) (positive : 0 < modulus) :
    ¬Bad33 modulus generator alice bob := by
  rintro (disagree | values | cost | aliceBound | bobBound)
  · exact disagree (exchange_agrees modulus generator alice bob)
  · exact values (counted_exchange_values modulus generator alice bob)
  · exact cost (exchange_work_cap modulus generator alice bob)
  · exact aliceBound (DiffieHellman.public_value_bounded modulus generator alice positive)
  · exact bobBound (DiffieHellman.public_value_bounded modulus generator bob positive)

def injectedReadout : Nat := 0

theorem injected_derived_pair {Key : Type} (derive : Nat → Key) (modulus alice bob : Nat)
    (alicePositive : 0 < alice) (bobPositive : 0 < bob) :
    derive (DiffieHellman.shared modulus modulus alice) = derive injectedReadout ∧
    derive (DiffieHellman.shared modulus modulus bob) = derive injectedReadout := by
  simp only [PublicKeyMITM.injected_modulus_secret modulus alice alicePositive,
    PublicKeyMITM.injected_modulus_secret modulus bob bobPositive, injectedReadout, and_self]

theorem injected_zero_exponent_boundary (modulus : Nat) (large : 1 < modulus) :
    DiffieHellman.shared modulus modulus 0 = 1 := by
  simp [DiffieHellman.shared, powMod, Nat.mod_eq_of_lt large]

def Bad34 (modulus alice bob : Nat) : Prop :=
  DiffieHellman.shared modulus modulus alice ≠ injectedReadout ∨
    DiffieHellman.shared modulus modulus bob ≠ injectedReadout ∨
    PublicKeyMITM.validPeer modulus modulus ∨
    ¬((countedPower modulus alice modulus).2 + (countedPower modulus bob modulus).2 ≤
      2 * (alice.log2 + bob.log2 + 2))

theorem no_bad_34 (modulus alice bob : Nat) (alicePositive : 0 < alice) (bobPositive : 0 < bob) :
    ¬Bad34 modulus alice bob := by
  rintro (aliceWrong | bobWrong | accepted | cost)
  · exact aliceWrong (PublicKeyMITM.injected_modulus_secret modulus alice alicePositive)
  · exact bobWrong (PublicKeyMITM.injected_modulus_secret modulus bob bobPositive)
  · exact PublicKeyMITM.validation_rejects_modulus modulus accepted
  · have a := multiplication_cap modulus alice modulus
    have b := multiplication_cap modulus bob modulus
    exact cost (by omega)

theorem one_sided_complete_candidates (modulus injectedGenerator alice bob : Nat)
    (large : 2 < modulus) (supported : Supported modulus injectedGenerator) :
    DiffieHellman.shared modulus (DiffieHellman.publicValue modulus injectedGenerator bob) alice ∈
      candidates modulus injectedGenerator := by
  rw [DiffieHellman.shared_exponent]
  exact power_in_candidates modulus injectedGenerator (alice * bob) large supported

theorem forced_one_derived {Key : Type} (derive : Nat → Key) (modulus bob : Nat) (large : 1 < modulus) :
    derive (DiffieHellman.shared modulus 1 bob) = derive 1 := by
  exact congrArg derive (GeneratorMITM.chosen_public_one modulus bob large)

def Bad35 (modulus generator alice bob : Nat) : Prop :=
  recoverPublic modulus generator (DiffieHellman.publicValue modulus generator alice)
    (DiffieHellman.publicValue modulus generator bob) ≠
      some (DiffieHellman.shared modulus (DiffieHellman.publicValue modulus generator bob) alice) ∨
    (¬∀ value, value ∈ candidates modulus generator ↔
      ∃ a b, DiffieHellman.shared modulus (DiffieHellman.publicValue modulus generator b) a = value) ∨
    ¬(candidates modulus generator).length ≤ 2 ∨
    DiffieHellman.shared modulus (DiffieHellman.publicValue modulus generator bob) alice ∉ candidates modulus generator

theorem no_bad_35 (modulus generator alice bob : Nat) (large : 2 < modulus)
    (supported : Supported modulus generator) : ¬Bad35 modulus generator alice bob := by
  rintro (wrongOrNone | incomplete | count | missing)
  · exact wrongOrNone (public_readout_complete modulus generator alice bob large supported)
  · exact incomplete (fun value => candidates_exact modulus generator value large supported)
  · exact count (candidate_count modulus generator)
  · exact missing (one_sided_complete_candidates modulus generator alice bob large supported)

end Cryptopals.GroupFailureLedger
