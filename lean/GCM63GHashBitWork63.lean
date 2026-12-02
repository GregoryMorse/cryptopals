import Solution8_63
import GF128BitWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! A source-shaped GHASH recurrence. The charge counts word bit positions
for each field multiplication, 128 positions for each early-exit zero
comparison (including a terminal comparison), 128 for the input XOR and
128 for the block-loop control/list update. -/
namespace Cryptopals.GCM63GHashBitWork63

abbrev Word := GF128Bit.Word

def ghashAccWithBitWork (key state : Word) :
    List Word → Word × Nat
  | [] => (state, 0)
  | block :: rest =>
      let multiplied := GF128BitWork63.multiplyWithWork
        (state ^^^ block) key
      let later := ghashAccWithBitWork key multiplied.result rest
      (later.1,
        later.2 + GF128BitWork63.bitUnits multiplied +
          128 * (multiplied.rounds + 1) + 256)

theorem ghash_acc_result (key state : Word) (blocks : List Word) :
    (ghashAccWithBitWork key state blocks).1 =
      GCMNonceReuse.ghashWordsAcc key state blocks := by
  induction blocks generalizing state with
  | nil => rfl
  | cons block rest ih =>
      simp only [ghashAccWithBitWork, GCMNonceReuse.ghashWordsAcc]
      rw [ih, GF128BitWork63.multiply_work_result]

theorem ghash_acc_charge_le (key state : Word) (blocks : List Word) :
    (ghashAccWithBitWork key state blocks).2 ≤
      115328 * blocks.length := by
  induction blocks generalizing state with
  | nil => simp [ghashAccWithBitWork]
  | cons block rest ih =>
      let multiplied := GF128BitWork63.multiplyWithWork
        (state ^^^ block) key
      have tail := ih multiplied.result
      have bits := GF128BitWork63.multiply_work_bit_units_le
        (state ^^^ block) key
      have rounds : multiplied.rounds ≤ 128 := by
        exact GF128BitWork63.multiply_while_work_rounds_le
          128 0 (state ^^^ block) key
      dsimp [multiplied] at tail rounds
      simp only [ghashAccWithBitWork, List.length_cons]
      omega

def ghashWithBitWork (key : Word) (blocks : List Word) :
    Word × Nat := ghashAccWithBitWork key 0 blocks

theorem ghash_result (key : Word) (blocks : List Word) :
    (ghashWithBitWork key blocks).1 =
      GCMNonceReuse.ghashWords key blocks := by
  exact ghash_acc_result key 0 blocks

theorem ghash_charge_le (key : Word) (blocks : List Word) :
    (ghashWithBitWork key blocks).2 ≤
      115328 * blocks.length :=
  ghash_acc_charge_le key 0 blocks

end Cryptopals.GCM63GHashBitWork63