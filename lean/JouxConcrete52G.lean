import JouxConcrete52Core

namespace Cryptopals.JouxConcrete

theorem g_common_0 : compress2 (0x00, 0x00)
    (Cryptopals.AES128.fromHex "00000000000000000000000000000001") = (0x58, 0xe2) := by decide +kernel
theorem g_common_1 : compress2 (0x58, 0xe2)
    (Cryptopals.AES128.fromHex "01000000000000000000000000000002") = (0x5b, 0x8f) := by decide +kernel
theorem g_common_2 : compress2 (0x5b, 0x8f)
    (Cryptopals.AES128.fromHex "02000000000000000000000000000004") = (0x84, 0xe4) := by decide +kernel
theorem g_common_3 : compress2 (0x84, 0xe4)
    (Cryptopals.AES128.fromHex "03000000000000000000000000000020") = (0x80, 0xda) := by decide +kernel
theorem g_common_4 : compress2 (0x80, 0xda)
    (Cryptopals.AES128.fromHex "04000000000000000000000000000018") = (0xd2, 0x23) := by decide +kernel
theorem g_common_5 : compress2 (0xd2, 0x23)
    (Cryptopals.AES128.fromHex "0500000000000000000000000000000a") = (0x8b, 0xa0) := by decide +kernel
theorem g_left_6 : compress2 (0x8b, 0xa0)
    (Cryptopals.AES128.fromHex "06000000000000000000000000000015") = (0xd5, 0xdd) := by decide +kernel
theorem g_left_7 : compress2 (0xd5, 0xdd)
    (Cryptopals.AES128.fromHex "07000000000000000000000000000022") = (0x46, 0xd2) := by decide +kernel
theorem g_left_8 : compress2 (0x46, 0xd2)
    (Cryptopals.AES128.fromHex "08000000000000000000000000000002") = (0x8a, 0x9d) := by decide +kernel
theorem g_left_9 : compress2 (0x8a, 0x9d)
    paddingBlock = (0x26, 0x66) := by decide +kernel
theorem g_right_6 : compress2 (0x8b, 0xa0)
    (Cryptopals.AES128.fromHex "0600000000000000000000000000002b") = (0xe9, 0x04) := by decide +kernel
theorem g_right_7 : compress2 (0xe9, 0x04)
    (Cryptopals.AES128.fromHex "07000000000000000000000000000008") = (0x17, 0x43) := by decide +kernel
theorem g_right_8 : compress2 (0x17, 0x43)
    (Cryptopals.AES128.fromHex "08000000000000000000000000000011") = (0xab, 0x84) := by decide +kernel
theorem g_right_9 : compress2 (0xab, 0x84)
    paddingBlock = (0x26, 0x66) := by decide +kernel
theorem g_left_digest : digest2 leftBlocks = (0x26, 0x66) := by
  simp only [digest2, leftBlocks, List.cons_append, List.nil_append, List.foldl_cons, List.foldl_nil]
  rw [g_common_0, g_common_1, g_common_2, g_common_3, g_common_4, g_common_5, g_left_6, g_left_7, g_left_8, g_left_9]
theorem g_right_digest : digest2 rightBlocks = (0x26, 0x66) := by
  simp only [digest2, rightBlocks, List.cons_append, List.nil_append, List.foldl_cons, List.foldl_nil]
  rw [g_common_0, g_common_1, g_common_2, g_common_3, g_common_4, g_common_5, g_right_6, g_right_7, g_right_8, g_right_9]

end Cryptopals.JouxConcrete
