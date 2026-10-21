import JouxFull
import JouxConcrete52F

namespace Cryptopals.JouxConcrete

def collisionPairs : List (Block × Block) := [
  (Cryptopals.AES128.fromHex "00000000000000000000000000000001", Cryptopals.AES128.fromHex "00000000000000000000000000000010"),
  (Cryptopals.AES128.fromHex "01000000000000000000000000000002", Cryptopals.AES128.fromHex "0100000000000000000000000000000f"),
  (Cryptopals.AES128.fromHex "02000000000000000000000000000004", Cryptopals.AES128.fromHex "0200000000000000000000000000000e"),
  (Cryptopals.AES128.fromHex "03000000000000000000000000000006", Cryptopals.AES128.fromHex "03000000000000000000000000000020"),
  (Cryptopals.AES128.fromHex "04000000000000000000000000000018", Cryptopals.AES128.fromHex "04000000000000000000000000000029"),
  (Cryptopals.AES128.fromHex "05000000000000000000000000000006", Cryptopals.AES128.fromHex "0500000000000000000000000000000a"),
  (Cryptopals.AES128.fromHex "06000000000000000000000000000015", Cryptopals.AES128.fromHex "0600000000000000000000000000002b"),
  (Cryptopals.AES128.fromHex "07000000000000000000000000000008", Cryptopals.AES128.fromHex "07000000000000000000000000000022"),
  (Cryptopals.AES128.fromHex "08000000000000000000000000000002", Cryptopals.AES128.fromHex "08000000000000000000000000000011")]

theorem f_pair_0_1 : compress1 0x00
    (Cryptopals.AES128.fromHex "00000000000000000000000000000010") = 0x58 := by decide +kernel
theorem f_pair_1_1 : compress1 0x58
    (Cryptopals.AES128.fromHex "0100000000000000000000000000000f") = 0x03 := by decide +kernel
theorem f_pair_2_1 : compress1 0x03
    (Cryptopals.AES128.fromHex "0200000000000000000000000000000e") = 0x0d := by decide +kernel
theorem f_pair_3_0 : compress1 0x0d
    (Cryptopals.AES128.fromHex "03000000000000000000000000000006") = 0x0b := by decide +kernel
theorem f_pair_4_1 : compress1 0x0b
    (Cryptopals.AES128.fromHex "04000000000000000000000000000029") = 0xbb := by decide +kernel
theorem f_pair_5_0 : compress1 0xbb
    (Cryptopals.AES128.fromHex "05000000000000000000000000000006") = 0x47 := by decide +kernel

theorem pairs_distinct : ∀ pair ∈ collisionPairs, pair.1 ≠ pair.2 := by
  decide +kernel

theorem pairs_valid : Cryptopals.JouxFull.validPairs compress1 0 collisionPairs := by
  simp only [Cryptopals.JouxFull.validPairs, collisionPairs]
  simp only [f_common_0, f_pair_0_1, f_common_1, f_pair_1_1, f_common_2, f_pair_2_1, f_pair_3_0, f_common_3, f_common_4, f_pair_4_1, f_pair_5_0, f_common_5, f_left_6, f_right_6, f_right_7, f_left_7, f_left_8, f_right_8, true_and]

theorem concrete_path_count : (Cryptopals.JouxFull.paths collisionPairs).length = 512 := by
  rw [Cryptopals.JouxFull.paths_count]
  decide

theorem concrete_paths_distinct : (Cryptopals.JouxFull.paths collisionPairs).Nodup :=
  Cryptopals.JouxFull.paths_nodup collisionPairs pairs_distinct

theorem concrete_equal_digests (left right : List Block)
    (leftMember : left ∈ Cryptopals.JouxFull.paths collisionPairs)
    (rightMember : right ∈ Cryptopals.JouxFull.paths collisionPairs) :
    digest1 left = digest1 right := by
  exact Cryptopals.JouxFull.equal_digests_after_length_padding compress1
    (fun _ => [paddingBlock]) 0 collisionPairs pairs_valid
    left right leftMember rightMember

end Cryptopals.JouxConcrete
