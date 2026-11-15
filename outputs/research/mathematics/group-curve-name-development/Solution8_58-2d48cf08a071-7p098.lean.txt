import ModularArithmetic
import Pratt58
import IncrementalBabyTable
import Mathlib.Data.Nat.Sqrt
import Mathlib.Data.ZMod.Units
import Mathlib.Tactic.NormNum

/-! Pollard-lambda completion after a partial congruence. -/
namespace Cryptopals.Kangaroo
open Cryptopals.ModularArithmetic

def fieldModulus : Nat := 11470374874925275658116663507232161402086650258453896274534991676898999262641581519101074740642369848233294239851519212341844337347119899874391456329785623
def subgroupOrder : Nat := 335062023296420808191071248367701059461
def confinementModulus : Nat := 448058868191464583449381646
private def generator : Nat := 622952335333961296978159266084741085889881358738459939978290179936063635566740258555167783009058567397963466103140082647486611657350811560630587013183357
private def target20 : Nat := 7760073848032689505395005705677365876654629189298052775754597607446617558600394076764814236081991643094239886772481052254010323780165093955236429914607119
private def target40 : Nat := 9388897478013399550694114614498790691034187453089355259602614074132918843899833277397448144245883225611726912025846772975325932794909655215329941809013733

theorem modular_power_cast (base exponent modulus : Nat) :
    ((powMod base exponent modulus : Nat) : ZMod modulus) =
      (base : ZMod modulus) ^ exponent := by
  rw [powMod_eq, ZMod.natCast_mod, Nat.cast_pow]

theorem published_small_vector_power :
    powMod generator 705485 fieldModulus = target20 := by
  norm_num [powMod, generator, fieldModulus, target20]

theorem published_large_vector_power :
    powMod generator 359579674340 fieldModulus = target40 := by
  norm_num [powMod, generator, fieldModulus, target40]

theorem published_subgroup_divides_field_order :
    (fieldModulus - 1) % subgroupOrder = 0 := by
  norm_num [fieldModulus, subgroupOrder]

set_option maxRecDepth 4096 in
theorem published_generator_period :
    powMod generator subgroupOrder fieldModulus = 1 := by
  norm_num [powMod, generator, subgroupOrder, fieldModulus]

theorem published_generator_nonidentity :
    generator % fieldModulus ≠ 1 := by
  norm_num [generator, fieldModulus]

theorem published_generator_coprime :
    generator.Coprime fieldModulus := by
  norm_num [Nat.Coprime, generator, fieldModulus]

def generatorUnit : (ZMod fieldModulus)ˣ :=
  ZMod.unitOfCoprime generator published_generator_coprime

set_option maxRecDepth 4096 in
set_option linter.style.haveILetI false in
theorem published_generator_exact_order : orderOf generatorUnit = subgroupOrder := by
  haveI : Fact subgroupOrder.Prime :=
    ⟨by simpa [subgroupOrder] using
      Pratt58.prime_335062023296420808191071248367701059461⟩
  have periodZ : (generator : ZMod fieldModulus) ^ subgroupOrder = 1 := by
    have casted := congrArg (fun n : Nat => (n : ZMod fieldModulus))
      published_generator_period
    rw [modular_power_cast] at casted
    exact casted
  have periodUnit : generatorUnit ^ subgroupOrder = 1 := by
    apply Units.ext
    simpa [generatorUnit, ZMod.coe_unitOfCoprime] using periodZ
  have nonidentityZ : (generator : ZMod fieldModulus) ≠ 1 := by
    intro h
    apply published_generator_nonidentity
    have casted := congrArg ZMod.val h
    rw [ZMod.val_natCast, ZMod.val_one_eq_one_mod] at casted
    have oneMod : 1 % fieldModulus = 1 := by norm_num [fieldModulus]
    exact casted.trans oneMod
  have nonidentityUnit : generatorUnit ≠ 1 := by
    intro h
    apply nonidentityZ
    have casted := congrArg (fun u : (ZMod fieldModulus)ˣ => (u : ZMod fieldModulus)) h
    simpa [generatorUnit, ZMod.coe_unitOfCoprime] using casted
  exact orderOf_eq_prime periodUnit nonidentityUnit

theorem published_target20_coprime : target20.Coprime fieldModulus := by
  norm_num [Nat.Coprime, target20, fieldModulus]

private def target20Unit : (ZMod fieldModulus)ˣ :=
  ZMod.unitOfCoprime target20 published_target20_coprime

theorem published_target20_is_generator_power :
    target20Unit = generatorUnit ^ 705485 := by
  have casted := congrArg (fun n : Nat => (n : ZMod fieldModulus))
    published_small_vector_power
  rw [modular_power_cast] at casted
  apply Units.ext
  simpa [target20Unit, generatorUnit, ZMod.coe_unitOfCoprime] using casted.symm

theorem published_small_vector_exact_log :
    IncrementalBabyTable.walkHostBoundedLog generatorUnit target20Unit (2 ^ 20) =
      some 705485 := by
  apply IncrementalBabyTable.walk_host_recovers_exponent
  · decide
  · exact published_target20_is_generator_power
  · rw [published_generator_exact_order]
    decide

theorem published_target40_coprime : target40.Coprime fieldModulus := by
  norm_num [Nat.Coprime, target40, fieldModulus]

private def target40Unit : (ZMod fieldModulus)ˣ :=
  ZMod.unitOfCoprime target40 published_target40_coprime

theorem published_target40_is_generator_power :
    target40Unit = generatorUnit ^ 359579674340 := by
  have casted := congrArg (fun n : Nat => (n : ZMod fieldModulus))
    published_large_vector_power
  rw [modular_power_cast] at casted
  apply Units.ext
  simpa [target40Unit, generatorUnit, ZMod.coe_unitOfCoprime] using casted.symm

theorem published_large_vector_exact_log :
    IncrementalBabyTable.walkHostBoundedLog generatorUnit target40Unit (2 ^ 40) =
      some 359579674340 := by
  apply IncrementalBabyTable.walk_host_recovers_exponent
  · decide
  · exact published_target40_is_generator_power
  · rw [published_generator_exact_order]
    decide

theorem published_reduced_base_exact_order :
    orderOf (generatorUnit ^ confinementModulus) = subgroupOrder := by
  have coprime : (orderOf generatorUnit).Coprime confinementModulus := by
    rw [published_generator_exact_order]
    norm_num [Nat.Coprime, subgroupOrder, confinementModulus]
  rw [coprime.orderOf_pow, published_generator_exact_order]

/-- The kangaroo walk supplies only a candidate. Both hosts check its interval
    and original group equation; an escaped or rejected walk runs the complete
    deterministic baby-step/giant-step fallback. -/
def checkedKangarooOrFallback {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) (fast : Option Nat) : Option Nat :=
  match fast with
  | some candidate =>
      if candidate ≤ upper ∧ base ^ candidate = target then some candidate
      else IncrementalBabyTable.walkHostBoundedLog base target upper
  | none => IncrementalBabyTable.walkHostBoundedLog base target upper

theorem checked_kangaroo_or_fallback_recovers {G : Type*} [CommGroup G]
    [DecidableEq G] (base target : G) (secret upper : Nat) (fast : Option Nat)
    (within : secret ≤ upper) (targetValue : target = base ^ secret)
    (orderBound : upper < orderOf base) :
    checkedKangarooOrFallback base target upper fast = some secret := by
  have fallback : IncrementalBabyTable.walkHostBoundedLog base target upper =
      some secret :=
    IncrementalBabyTable.walk_host_recovers_exponent base target secret upper
      within targetValue orderBound
  cases fast with
  | none => simpa [checkedKangarooOrFallback] using fallback
  | some candidate =>
      by_cases accepted : candidate ≤ upper ∧ base ^ candidate = target
      · have exact : candidate = secret := by
          apply pow_injOn_Iio_orderOf
            (lt_of_le_of_lt accepted.1 orderBound)
            (lt_of_le_of_lt within orderBound)
          exact accepted.2.trans targetValue
        simpa [checkedKangarooOrFallback, accepted] using congrArg some exact
      · simpa [checkedKangarooOrFallback, accepted] using fallback

theorem checked_kangaroo_of_complete_fallback {G : Type*} [CommGroup G]
    [DecidableEq G] (base target : G) (secret upper : Nat)
    (fast : Option Nat)
    (fallback : IncrementalBabyTable.walkHostBoundedLog base target upper =
      some secret)
    (orderBound : upper < orderOf base) :
    checkedKangarooOrFallback base target upper fast = some secret := by
  have checked := IncrementalBabyTable.walk_host_sound
    base target upper secret fallback
  exact checked_kangaroo_or_fallback_recovers base target secret upper fast
    checked.1 checked.2.symm orderBound

/-- The completed exponent is exactly the public residue plus its bounded
    quotient, rather than merely a congruent exponent. -/
theorem quotient_reconstruction (secret modulus : Nat) :
    secret % modulus + secret / modulus * modulus = secret := by
  simpa [Nat.mul_comm] using Nat.mod_add_div secret modulus

/-- The upper bound used by both implementations contains the actual quotient
    whenever the secret is below the published subgroup order. -/
theorem quotient_within_host_interval (secret order modulus : Nat)
    (positive : 0 < modulus) (within : secret < order) :
    secret / modulus ≤
      (order - 1 - secret % modulus) / modulus := by
  have secretWithin : secret ≤ order - 1 := by omega
  have reducedWithin := Nat.sub_le_sub_right secretWithin (secret % modulus)
  have divided : (secret - secret % modulus) / modulus ≤
      (order - 1 - secret % modulus) / modulus :=
    Nat.div_le_div_right reducedWithin
  have decomposition := quotient_reconstruction secret modulus
  have reduced : secret - secret % modulus = secret / modulus * modulus := by omega
  rw [reduced, Nat.mul_comm (secret / modulus) modulus,
    Nat.mul_div_cancel_left _ positive] at divided
  exact divided

theorem transformed_target (p g residue quotient modulus : Nat) :
    powMod g (residue + quotient * modulus) p =
      (powMod g residue p * powMod (powMod g modulus p) quotient p) % p := by
  rw [power_add, nested_power, Nat.mul_comm quotient modulus]

theorem official_small_interval_index :
    705485 < 2^20 + 1 := by decide

theorem official_large_interval_index :
    359579674340 < 2^40 + 1 := by decide

theorem published_confinement_modulus :
    2 * 12457 * 14741 * 18061 * 31193 * 33941 * 63803 =
      448058868191464583449381646 := by
  decide

theorem published_quotient_upper :
    (335062023296420808191071248367701059461 - 1) /
      448058868191464583449381646 = 747808038369 := by
  decide

theorem official_large_bsgs_width :
    Nat.sqrt (2 ^ 40) + 1 = 1048577 := by
  have exactRoot : 1048576 = Nat.sqrt (2 ^ 40) := by
    apply Nat.eq_sqrt.mpr
    constructor <;> decide
  omega

theorem published_quotient_bsgs_width :
    Nat.sqrt 747808038369 + 1 = 864759 := by
  have exactRoot : 864758 = Nat.sqrt 747808038369 := by
    apply Nat.eq_sqrt.mpr
    constructor <;> decide
  omega

theorem published_quotient_width_bound (residue : Nat) :
    Nat.sqrt ((335062023296420808191071248367701059461 - 1 - residue) /
      448058868191464583449381646) + 1 ≤ 864759 := by
  have upperBound :
      (335062023296420808191071248367701059461 - 1 - residue) /
        448058868191464583449381646 ≤
      (335062023296420808191071248367701059461 - 1) /
        448058868191464583449381646 :=
    Nat.div_le_div_right (Nat.sub_le _ _)
  have rootBound := Nat.sqrt_le_sqrt upperBound
  rw [published_quotient_upper] at rootBound
  have maxWidth := published_quotient_bsgs_width
  omega

theorem published_bsgs_widths_fit_int32 :
    1048577 < 2 ^ 31 ∧ 864759 < 2 ^ 31 := by
  decide

def tameStepCount (jumpBits runway : Nat) : Nat :=
  runway * (2 ^ jumpBits - 1) / jumpBits

theorem official_kangaroo_step_caps :
    tameStepCount 7 4 = 72 ∧
      4 * tameStepCount 7 4 = 288 ∧
      tameStepCount 23 4 = 1458888 ∧
      4 * tameStepCount 23 4 = 5835552 := by
  decide

theorem official_walk_and_table_iteration_caps :
    1048577 < 2 ^ 31 ∧
      864759 < 2 ^ 31 ∧
      1458888 + 5835552 + 2 * 1048577 = 9391594 ∧
      1458888 + 5835552 + 2 * 864759 = 9023958 := by
  decide

/-- Once the confinement oracle has supplied the correct residue, the exact
    reduced-base order and complete bounded search recover the quotient for
    every secret in the published subgroup range. -/
theorem confinement_quotient_exact (secret : Nat)
    (secretWithin : secret < subgroupOrder) :
    let residue := secret % confinementModulus
    let upper := (subgroupOrder - 1 - residue) / confinementModulus
    IncrementalBabyTable.walkHostBoundedLog
      (generatorUnit ^ confinementModulus)
      (generatorUnit ^ secret / generatorUnit ^ residue) upper =
        some (secret / confinementModulus) := by
  dsimp only
  have positive : 0 < confinementModulus := by decide
  have quotientWithin := quotient_within_host_interval secret subgroupOrder
    confinementModulus positive secretWithin
  have decomposition := quotient_reconstruction secret confinementModulus
  have powerSplit : generatorUnit ^ secret =
      generatorUnit ^ (secret % confinementModulus) *
        (generatorUnit ^ confinementModulus) ^
          (secret / confinementModulus) := by
    calc
      generatorUnit ^ secret =
          generatorUnit ^ (secret % confinementModulus +
            secret / confinementModulus * confinementModulus) :=
        congrArg (fun n => generatorUnit ^ n) decomposition.symm
      _ = generatorUnit ^ (secret % confinementModulus) *
          (generatorUnit ^ confinementModulus) ^
            (secret / confinementModulus) := by
        rw [pow_add, ← pow_mul,
          Nat.mul_comm (secret / confinementModulus) confinementModulus]
  have targetValue :
      generatorUnit ^ secret / generatorUnit ^ (secret % confinementModulus) =
        (generatorUnit ^ confinementModulus) ^
          (secret / confinementModulus) := by
    rw [powerSplit]
    exact mul_div_cancel_left _ _
  have upperBound :
      (subgroupOrder - 1 - secret % confinementModulus) / confinementModulus ≤
        747808038369 := by
    have h :
        (subgroupOrder - 1 - secret % confinementModulus) / confinementModulus ≤
          (subgroupOrder - 1) / confinementModulus :=
      Nat.div_le_div_right
        (Nat.sub_le (subgroupOrder - 1) (secret % confinementModulus))
    have maximum : (subgroupOrder - 1) / confinementModulus = 747808038369 := by
      exact published_quotient_upper
    exact h.trans maximum.le
  have belowOrder :
      (subgroupOrder - 1 - secret % confinementModulus) / confinementModulus <
        orderOf (generatorUnit ^ confinementModulus) := by
    rw [published_reduced_base_exact_order]
    have numeric : 747808038369 < subgroupOrder := by decide
    omega
  exact IncrementalBabyTable.walk_host_recovers_exponent
    (generatorUnit ^ confinementModulus)
    (generatorUnit ^ secret / generatorUnit ^ (secret % confinementModulus))
    (secret / confinementModulus)
    ((subgroupOrder - 1 - secret % confinementModulus) / confinementModulus)
    quotientWithin targetValue belowOrder

theorem quotient_upper_below_reduced_order (residue : Nat) :
    (subgroupOrder - 1 - residue) / confinementModulus <
      orderOf (generatorUnit ^ confinementModulus) := by
  rw [published_reduced_base_exact_order]
  have bound : (subgroupOrder - 1 - residue) / confinementModulus ≤
      (subgroupOrder - 1) / confinementModulus :=
    Nat.div_le_div_right (Nat.sub_le _ _)
  have maximum : (subgroupOrder - 1) / confinementModulus =
      747808038369 := published_quotient_upper
  rw [maximum] at bound
  have numeric : 747808038369 < subgroupOrder := by decide
  omega

theorem confinement_quotient_checked_fast (secret : Nat)
    (secretWithin : secret < subgroupOrder) (fast : Option Nat) :
    let residue := secret % confinementModulus
    let upper := (subgroupOrder - 1 - residue) / confinementModulus
    checkedKangarooOrFallback
      (generatorUnit ^ confinementModulus)
      (generatorUnit ^ secret / generatorUnit ^ residue) upper fast =
        some (secret / confinementModulus) := by
  dsimp only
  exact checked_kangaroo_of_complete_fallback _ _ _ _ fast
    (confinement_quotient_exact secret secretWithin)
    (quotient_upper_below_reduced_order _)

theorem published_secret_quotient_exact :
    IncrementalBabyTable.walkHostBoundedLog
      (generatorUnit ^ confinementModulus)
      (generatorUnit ^ 289819783982947128902498613471169515821 /
        generatorUnit ^ 182240914950839603829239011)
      747808038369 = some 646834165235 := by
  have secretWithin :
      289819783982947128902498613471169515821 < subgroupOrder := by decide
  have recovered := confinement_quotient_exact
    289819783982947128902498613471169515821 secretWithin
  have residue :
      289819783982947128902498613471169515821 % confinementModulus =
        182240914950839603829239011 := by decide
  have quotient :
      289819783982947128902498613471169515821 / confinementModulus =
        646834165235 := by decide
  have upper :
      (subgroupOrder - 1 - 182240914950839603829239011) /
        confinementModulus = 747808038369 := by decide
  simpa only [residue, quotient, upper] using recovered

def run : IO Unit := IO.println "58: kangaroo interval transformation and official bounds proved"
end Cryptopals.Kangaroo
