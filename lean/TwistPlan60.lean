import TwistOrder60
import TwistTrialCertificates60

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 65536

namespace Cryptopals.TwistPlan60
open TwistParameters60

/-- The factor list is computed from the counter result. Even powers of two
are excluded by the valuation-one screen, rather than silently treated as
odd prime-order subgroups. -/
def orders (count : Nat) : List Nat :=
  (SubgroupPlan57.trialFrom factorLimit factorFuel 2 count).filter
    (fun order => decide (2 < order ∧ SubgroupArithmetic57.gcdLoop order (count / order) = 1))

def modulus (count : Nat) : Nat := (orders count).prod

def referenceCount : Nat := 233970423115425145549737651362517029924

attribute [local irreducible] SubgroupPlan57.trialFrom

theorem reference_orders : orders referenceCount =
    [11,107,197,1621,105143,405373,2323367] := by
  unfold orders
  change (SubgroupPlan57.trialFrom 16777215 8388608 2
    233970423115425145549737651362517029924).filter _ = _
  rw [TwistTrialCertificates60.manual_twist_factors]
  decide +kernel

theorem reference_modulus : modulus referenceCount = 37220200115549684379403037 := by
  rw [modulus, reference_orders]
  decide +kernel

theorem selected_primes : ∀ order ∈ orders referenceCount, order.Prime := by
  intro order member
  rw [reference_orders] at member
  simp only [List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals norm_num

theorem selected_admissions : ∀ order ∈ orders referenceCount,
    order ∣ referenceCount ∧ order.Coprime (referenceCount / order) ∧
    order % 2 = 1 ∧ order < 2^width ∧ referenceCount / order < 2^width := by
  rw [reference_orders]
  decide +kernel

theorem combined_admission : modulus referenceCount ∣ referenceCount ∧
    (modulus referenceCount).Coprime (referenceCount / modulus referenceCount) ∧
    modulus referenceCount % 2 = 1 ∧ modulus referenceCount < 2^width ∧
    referenceCount / modulus referenceCount < 2^width := by
  rw [reference_modulus]
  decide +kernel

theorem exact_prime_divisors (prime : Nat) (isPrime : prime.Prime) :
    prime ∣ modulus referenceCount ↔ prime ∈ orders referenceCount := by
  rw [modulus]
  constructor
  · intro divides
    exact mem_list_primes_of_dvd_prod isPrime.prime
      (fun value member => (selected_primes value member).prime) divides
  · intro member
    exact List.dvd_prod member

theorem readout_sizes : (orders referenceCount).length = 7 ∧
    ((orders referenceCount).map (fun order => order / 2)).sum = 1417906 ∧
    2 ^ (orders referenceCount).length = 128 := by
  rw [reference_orders]
  decide +kernel

theorem remaining_interval : (baseOrder - 1) / modulus referenceCount = 785764257006 ∧
    Nat.sqrt ((baseOrder - 1) / modulus referenceCount) + 1 = 886434 ∧
    baseOrder.Coprime (modulus referenceCount) := by
  rw [reference_modulus]
  decide +kernel

theorem computed_orders (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    orders (TwistOrder60.twistCount accelerated template rounds cap tables) = orders referenceCount := by
  rw [(TwistOrder60.computed_published_counts accelerated template rounds cap tables).2]
  rfl

end Cryptopals.TwistPlan60
