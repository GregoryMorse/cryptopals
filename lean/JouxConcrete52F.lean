import JouxConcrete52Core

namespace Cryptopals.JouxConcrete

theorem f_common_0 : compress1 0x00
    (Cryptopals.AES128.fromHex "00000000000000000000000000000001") = 0x58 := by decide +kernel
theorem f_common_1 : compress1 0x58
    (Cryptopals.AES128.fromHex "01000000000000000000000000000002") = 0x03 := by decide +kernel
theorem f_common_2 : compress1 0x03
    (Cryptopals.AES128.fromHex "02000000000000000000000000000004") = 0x0d := by decide +kernel
theorem f_common_3 : compress1 0x0d
    (Cryptopals.AES128.fromHex "03000000000000000000000000000020") = 0x0b := by decide +kernel
theorem f_common_4 : compress1 0x0b
    (Cryptopals.AES128.fromHex "04000000000000000000000000000018") = 0xbb := by decide +kernel
theorem f_common_5 : compress1 0xbb
    (Cryptopals.AES128.fromHex "0500000000000000000000000000000a") = 0x47 := by decide +kernel
theorem f_left_6 : compress1 0x47
    (Cryptopals.AES128.fromHex "06000000000000000000000000000015") = 0x97 := by decide +kernel
theorem f_left_7 : compress1 0x97
    (Cryptopals.AES128.fromHex "07000000000000000000000000000022") = 0xbd := by decide +kernel
theorem f_left_8 : compress1 0xbd
    (Cryptopals.AES128.fromHex "08000000000000000000000000000002") = 0x5d := by decide +kernel
theorem f_left_9 : compress1 0x5d
    paddingBlock = 0x4b := by decide +kernel
theorem f_right_6 : compress1 0x47
    (Cryptopals.AES128.fromHex "0600000000000000000000000000002b") = 0x97 := by decide +kernel
theorem f_right_7 : compress1 0x97
    (Cryptopals.AES128.fromHex "07000000000000000000000000000008") = 0xbd := by decide +kernel
theorem f_right_8 : compress1 0xbd
    (Cryptopals.AES128.fromHex "08000000000000000000000000000011") = 0x5d := by decide +kernel
theorem f_left_digest : digest1 leftBlocks = 0x4b := by
  simp only [digest1, leftBlocks, List.cons_append, List.nil_append, List.foldl_cons, List.foldl_nil]
  rw [f_common_0, f_common_1, f_common_2, f_common_3, f_common_4, f_common_5, f_left_6, f_left_7, f_left_8, f_left_9]
theorem f_right_digest : digest1 rightBlocks = 0x4b := by
  simp only [digest1, rightBlocks, List.cons_append, List.nil_append, List.foldl_cons, List.foldl_nil]
  rw [f_common_0, f_common_1, f_common_2, f_common_3, f_common_4, f_common_5, f_right_6, f_right_7, f_right_8, f_left_9]

end Cryptopals.JouxConcrete
