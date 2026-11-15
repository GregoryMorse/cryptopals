import MD4PathWork55
import MD4DigestWork55
import MD4HostComplete55

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.MD4IndependentWork55

open MD4StepWork55 MD4SourceByteBridge55
abbrev Bytes := MD4HostComplete55.Bytes

private opaque path (candidate : Bytes) :
    {report : Report Bool //
      report.value = MD4Path55.allConditions.all (MD4Path55.holds (decode candidate)) ∧
      report.forward ≤ 2005 ∧ report.inverse ≤ 0} :=
  ⟨MD4PathWork55.run (decode candidate), MD4PathWork55.result _,
    MD4PathWork55.forward _, MD4PathWork55.inverse _⟩

private opaque hash (message : Bytes) :
    {report : Report MD4.State // report.value = MD4.digest message.toList ∧
      report.forward ≤ 96 ∧ report.inverse ≤ 0} :=
  ⟨MD4DigestWork55.digest message.toList, MD4DigestWork55.digest_result _,
    MD4DigestWork55.block_digest_forward _, MD4DigestWork55.digest_inverse _⟩

def equalDigests (candidate : Bytes) : Report Bool :=
  MD4BooleanWork55.pair (hash candidate).val (hash (partnerBytes candidate)).val
    (fun left right => decide (left = right))

theorem equal_digests_result (candidate : Bytes) :
    (equalDigests candidate).value =
      decide (MD4.digest candidate.toList = MD4.digest (partnerBytes candidate).toList) := by
  simp only [equalDigests, MD4BooleanWork55.pair_result, (hash candidate).property.1,
    (hash (partnerBytes candidate)).property.1]

theorem equal_digests_forward (candidate : Bytes) : (equalDigests candidate).forward ≤ 192 :=
  Nat.add_le_add (hash candidate).property.2.1 (hash (partnerBytes candidate)).property.2.1

theorem equal_digests_inverse (candidate : Bytes) : (equalDigests candidate).inverse ≤ 0 :=
  Nat.add_le_add (hash candidate).property.2.2 (hash (partnerBytes candidate)).property.2.2

def distinct (candidate : Bytes) : Report Bool :=
  pure (decide (candidate.toList ≠ (partnerBytes candidate).toList))

def collision (candidate : Bytes) : Report Bool :=
  MD4VerifierControlWork55.conjoin (distinct candidate) (fun _ => equalDigests candidate)

theorem collision_result (candidate : Bytes) :
    (collision candidate).value = decide
      (candidate.toList ≠ (partnerBytes candidate).toList ∧
       MD4.digest candidate.toList = MD4.digest (partnerBytes candidate).toList) := by
  simp only [collision, MD4VerifierControlWork55.conjoin_result, distinct, MD4StepWork55.pure,
    equal_digests_result, MD4VerifierControlWork55.decide_conjunction]

theorem collision_forward (candidate : Bytes) : (collision candidate).forward ≤ 192 :=
  MD4VerifierControlWork55.conjoin_forward _ _ 0 192 (Nat.le_refl _) (equal_digests_forward _)

theorem collision_inverse (candidate : Bytes) : (collision candidate).inverse ≤ 0 :=
  MD4VerifierControlWork55.conjoin_inverse _ _ 0 0 (Nat.le_refl _) (equal_digests_inverse _)

def run (candidate : Bytes) : Report Bool :=
  MD4VerifierControlWork55.conjoin (path candidate).val (fun _ => collision candidate)

theorem result (candidate : Bytes) : (run candidate).value = MD4HostComplete55.independentCheck candidate := by
  simp only [run, MD4VerifierControlWork55.conjoin_result, (path candidate).property.1,
    collision_result, MD4HostComplete55.independentCheck]

theorem forward (candidate : Bytes) : (run candidate).forward ≤ 2197 :=
  MD4VerifierControlWork55.conjoin_forward _ _ 2005 192 (path candidate).property.2.1 (collision_forward _)

theorem inverse (candidate : Bytes) : (run candidate).inverse ≤ 0 :=
  MD4VerifierControlWork55.conjoin_inverse _ _ 0 0 (path candidate).property.2.2 (collision_inverse _)

theorem weighted_price (candidate : Bytes) (forwardPrice inversePrice : Nat) :
    price forwardPrice inversePrice (run candidate) ≤ forwardPrice * 2197 := by
  have bound := Nat.add_le_add (Nat.mul_le_mul_left forwardPrice (forward candidate))
    (Nat.mul_le_mul_left inversePrice (inverse candidate))
  simpa only [price, Nat.mul_zero, Nat.add_zero] using bound

theorem unit_price (candidate : Bytes) : price 1 1 (run candidate) ≤ 2197 := by
  simpa only [Nat.one_mul] using weighted_price candidate 1 1

end Cryptopals.MD4IndependentWork55
