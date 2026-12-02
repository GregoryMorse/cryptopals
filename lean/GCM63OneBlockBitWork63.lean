import GF128PowerWork63
import GF128OneBlockUnique

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Source-shaped work for the deterministic one-block certificate:
GF(2^128) inversion by square-and-multiply, one multiplication and 127
squarings. Bit-position charges include the multiplier's zero checks and
128-bit control work for exponent and square loops. -/
namespace Cryptopals.GCM63OneBlockBitWork63

abbrev Word := GF128Bit.Word

def multiplyWithFullWork (left right : Word) : Word × Nat :=
  let multiplied := GF128BitWork63.multiplyWithWork left right
  (multiplied.result,
    GF128BitWork63.bitUnits multiplied +
      128 * (multiplied.rounds + 1))

theorem multiply_full_result (left right : Word) :
    (multiplyWithFullWork left right).1 = GF128Bit.multiply left right := by
  exact GF128BitWork63.multiply_work_result left right

theorem multiply_full_charge_le (left right : Word) :
    (multiplyWithFullWork left right).2 ≤ 115072 := by
  have bits := GF128BitWork63.multiply_work_bit_units_le left right
  have rounds := GF128BitWork63.multiply_while_work_rounds_le
    128 0 left right
  change (GF128BitWork63.multiplyWithWork left right).rounds ≤ 128 at rounds
  unfold multiplyWithFullWork
  dsimp only
  omega

def inverseFullCharge (value : Word) : Nat :=
  let work := GF128PowerWork63.inverseWithWork value
  work.bitCharge + 16512 * work.multiplicationCalls +
    128 * GF128PowerWork63.halvingSteps (2 ^ 128 - 2)

theorem inverse_full_result (value : Word) :
    (GF128PowerWork63.inverseWithWork value).result =
      GF128Power.inverseWord value :=
  GF128PowerWork63.inverse_work_result value

theorem inverse_full_charge_le (value : Word) :
    inverseFullCharge value ≤ 29474816 := by
  have bits := GF128PowerWork63.inverse_work_bit_charge_le value
  have calls := GF128PowerWork63.inverse_work_calls_le value
  simp only [inverseFullCharge,
    GF128PowerWork63.halving_steps_inverse]
  omega

def squareIterWithFullWork : Nat → Word → Word × Nat
  | 0, value => (value, 0)
  | steps + 1, value =>
      let squared := multiplyWithFullWork value value
      let later := squareIterWithFullWork steps squared.1
      (later.1, squared.2 + 128 + later.2)

theorem square_iter_full_result (steps : Nat) (value : Word) :
    (squareIterWithFullWork steps value).1 =
      GF128Bit.squareIter steps value := by
  induction steps generalizing value with
  | zero => rfl
  | succ steps ih =>
      simp only [squareIterWithFullWork, GF128Bit.squareIter]
      rw [ih, multiply_full_result]

theorem square_iter_full_charge_le (steps : Nat) (value : Word) :
    (squareIterWithFullWork steps value).2 ≤
      115200 * steps := by
  induction steps generalizing value with
  | zero => simp [squareIterWithFullWork]
  | succ steps ih =>
      have head := multiply_full_charge_le value value
      have tail := ih (multiplyWithFullWork value value).1
      change (multiplyWithFullWork value value).2 + 128 +
        (squareIterWithFullWork steps
          (multiplyWithFullWork value value).1).2 ≤
          115200 * (steps + 1)
      omega

def recoverOneBlockWithFullWork (left right leftTag rightTag : Word) :
    Word × Nat :=
  let difference := left ^^^ right
  let inverse := GF128PowerWork63.inverseWithWork difference
  let multiplied := multiplyWithFullWork
    (leftTag ^^^ rightTag) inverse.result
  let root := squareIterWithFullWork 127 multiplied.1
  (root.1, inverseFullCharge difference + multiplied.2 + root.2 + 384)

theorem recover_one_block_result
    (left right leftTag rightTag : Word) :
    (recoverOneBlockWithFullWork left right leftTag rightTag).1 =
      GF128WordRoot.chosenOneBlockCertificate leftTag rightTag
        (GF128Power.inverseWord (left ^^^ right)) := by
  unfold recoverOneBlockWithFullWork
  dsimp only
  rw [square_iter_full_result, multiply_full_result,
    inverse_full_result]
  rfl

theorem recover_one_block_charge_le
    (left right leftTag rightTag : Word) :
    (recoverOneBlockWithFullWork left right leftTag rightTag).2 ≤
      44220672 := by
  have inverse := inverse_full_charge_le (left ^^^ right)
  have multiplied := multiply_full_charge_le
    (leftTag ^^^ rightTag)
    (GF128PowerWork63.inverseWithWork (left ^^^ right)).result
  have root := square_iter_full_charge_le 127
    (multiplyWithFullWork
      (leftTag ^^^ rightTag)
      (GF128PowerWork63.inverseWithWork (left ^^^ right)).result).1
  change inverseFullCharge (left ^^^ right) +
    (multiplyWithFullWork
      (leftTag ^^^ rightTag)
      (GF128PowerWork63.inverseWithWork (left ^^^ right)).result).2 +
    (squareIterWithFullWork 127
      (multiplyWithFullWork
        (leftTag ^^^ rightTag)
        (GF128PowerWork63.inverseWithWork
          (left ^^^ right)).result).1).2 + 384 ≤ 44220672
  omega

/-- The source's distinct one-block pair supplies its own inverse. The
counted computation therefore returns the true key with zero recovery
failure on the admitted pair. -/
theorem recovered_one_block_key
    (aad left right length mask key : Word) (distinct : left ≠ right) :
    (recoverOneBlockWithFullWork left right
      (mask ^^^ GCMNonceReuse.ghashWords key [aad, left, length])
      (mask ^^^ GCMNonceReuse.ghashWords key [aad, right, length])).1 =
        key := by
  rw [recover_one_block_result]
  have differenceNonzero : left ^^^ right ≠ 0 := by
    intro zero
    exact distinct (BitVec.xor_eq_zero_iff.mp zero)
  exact GF128WordRoot.chosenOneBlockCertificate_correct
    aad left right length mask key
    (GF128Power.inverseWord (left ^^^ right))
    (GF128Power.inverseWord_correct (left ^^^ right)
      differenceNonzero)
end Cryptopals.GCM63OneBlockBitWork63