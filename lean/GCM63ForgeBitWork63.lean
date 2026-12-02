import GCM63Forgery
import GCM63GHashBitWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Count the two five-block GHASH passes, two tag XORs and packet/list
construction in the accepted fresh-packet step. -/
namespace Cryptopals.GCM63ForgeBitWork63

abbrev Word := GF128Bit.Word

def forgeTagWithBitWork (key : Word) (captured : GCM63Forgery.Packet)
    (newBlocks : List Word) : Word × Nat :=
  let oldHash := GCM63GHashBitWork63.ghashWithBitWork
    key captured.blocks
  let newHash := GCM63GHashBitWork63.ghashWithBitWork
    key newBlocks
  (captured.tag ^^^ oldHash.1 ^^^ newHash.1,
    oldHash.2 + newHash.2 + 384)

theorem forge_tag_result (key : Word)
    (captured : GCM63Forgery.Packet) (newBlocks : List Word) :
    (forgeTagWithBitWork key captured newBlocks).1 =
      GCM63Forgery.forgeTag key captured newBlocks := by
  simp [forgeTagWithBitWork, GCM63Forgery.forgeTag,
    GCM63GHashBitWork63.ghash_result]

theorem forge_tag_charge_le (key : Word)
    (captured : GCM63Forgery.Packet) (newBlocks : List Word) :
    (forgeTagWithBitWork key captured newBlocks).2 ≤
      115328 * (captured.blocks.length + newBlocks.length) + 384 := by
  have old := GCM63GHashBitWork63.ghash_charge_le
    key captured.blocks
  have fresh := GCM63GHashBitWork63.ghash_charge_le
    key newBlocks
  unfold forgeTagWithBitWork
  dsimp only
  omega

def forgeWithBitWork (key : Word) (captured : GCM63Forgery.Packet)
    (newBlocks : List Word) : GCM63Forgery.Packet × Nat :=
  let tag := forgeTagWithBitWork key captured newBlocks
  (⟨newBlocks, tag.1⟩, tag.2 + 128)

theorem forge_result (key : Word)
    (captured : GCM63Forgery.Packet) (newBlocks : List Word) :
    (forgeWithBitWork key captured newBlocks).1 =
      GCM63Forgery.forge key captured newBlocks := by
  simp [forgeWithBitWork, GCM63Forgery.forge, forge_tag_result]

theorem forge_charge_le (key : Word)
    (captured : GCM63Forgery.Packet) (newBlocks : List Word)
    (oldLength : captured.blocks.length = 5)
    (newLength : newBlocks.length = 5) :
    (forgeWithBitWork key captured newBlocks).2 ≤ 1153792 := by
  have tag := forge_tag_charge_le key captured newBlocks
  rw [oldLength, newLength] at tag
  unfold forgeWithBitWork
  dsimp only
  omega

end Cryptopals.GCM63ForgeBitWork63