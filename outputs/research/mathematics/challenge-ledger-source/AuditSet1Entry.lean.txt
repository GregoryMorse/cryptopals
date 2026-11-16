import Solution1_1
import Base64Inverse
import Solution1_2
import FixedXorHexInverse
import Solution1_3
import Solution1_3Certificate
import Solution1_4
import Solution1_5
import Solution1_6
import Solution1_7
import Solution1_8
import Set1Entry

#print axioms Cryptopals.HexToBase64.block_roundtrip
#print axioms Cryptopals.HexToBase64.block_inverse
#print axioms Cryptopals.HexToBase64.encode64_length
#print axioms Cryptopals.HexToBase64.decoded_hex_digit_is_nibble
#print axioms Cryptopals.HexToBase64.decoded_hex_values_are_bytes
#print axioms Cryptopals.HexToBase64.sextet_bounds
#print axioms Cryptopals.HexToBase64.hex_nibbles_roundtrip
#print axioms Cryptopals.HexToBase64.one_byte_tail
#print axioms Cryptopals.HexToBase64.two_byte_tail
#print axioms Cryptopals.HexToBase64.challenge1_correct
#print axioms Cryptopals.HexToBase64.challenge1_passes
#print axioms Cryptopals.HexToBase64.base64Digit_symbol_fin
#print axioms Cryptopals.HexToBase64.base64Digit_symbol
#print axioms Cryptopals.HexToBase64.symbol_ne_padding_fin
#print axioms Cryptopals.HexToBase64.symbol_ne_padding
#print axioms Cryptopals.HexToBase64.decode64_encode_one
#print axioms Cryptopals.HexToBase64.decode64_encode_two
#print axioms Cryptopals.HexToBase64.decode64_encode_step
#print axioms Cryptopals.HexToBase64.decode64_encode
#print axioms Cryptopals.FixedXor.xor_twice
#print axioms Cryptopals.FixedXor.xorBytes_length
#print axioms Cryptopals.FixedXor.xorBytes_twice
#print axioms Cryptopals.FixedXor.fixedXor_twice
#print axioms Cryptopals.FixedXor.rejects_unequal_lengths
#print axioms Cryptopals.FixedXor.xorBytes_comm
#print axioms Cryptopals.FixedXor.digit_roundtrip
#print axioms Cryptopals.FixedXor.decode_encoded_chars
#print axioms Cryptopals.FixedXor.decode_encode
#print axioms Cryptopals.FixedXor.challenge2_correct
#print axioms Cryptopals.FixedXor.fixedXor_comm
#print axioms Cryptopals.FixedXor.fixedXor_length
#print axioms Cryptopals.Search.best_ge_initial
#print axioms Cryptopals.Search.best_ge_member
#print axioms Cryptopals.Search.best_is_candidate
#print axioms Cryptopals.Search.best_recovers_unique
#print axioms Cryptopals.SingleByteXor.singleByteXor_twice
#print axioms Cryptopals.SingleByteXor.singleByteXor_length
#print axioms Cryptopals.SingleByteXor.all_keys
#print axioms Cryptopals.SingleByteXor.recover_optimal
#print axioms Cryptopals.SingleByteXor.recover_if_unique
#print axioms Cryptopals.SingleByteXor.challenge3_decryption
#print axioms Cryptopals.SingleByteXor.challenge3_unique
#print axioms Cryptopals.SingleByteXor.challenge3_key
#print axioms Cryptopals.DetectXor.normalizedScore_lt_iff_cross
#print axioms Cryptopals.DetectXor.detect_keeps_earlier_on_tie
#print axioms Cryptopals.DetectXor.detected_ge_every_line
#print axioms Cryptopals.DetectXor.detected_is_input
#print axioms Cryptopals.DetectXor.detects_unique_winner
#print axioms Cryptopals.DetectXor.rejects_no_lines
#print axioms Cryptopals.DetectXor.rejects_empty_line
#print axioms Cryptopals.DetectXor.challenge4_winning_decryption
#print axioms Cryptopals.RepeatingXor.xorStream_twice
#print axioms Cryptopals.RepeatingXor.xorStream_length
#print axioms Cryptopals.RepeatingXor.xorStream_append
#print axioms Cryptopals.RepeatingXor.keyStream_periodic
#print axioms Cryptopals.RepeatingXor.rejects_empty_key
#print axioms Cryptopals.RepeatingXor.repeatingKeyXor_twice
#print axioms Cryptopals.RepeatingXor.challenge5_correct
#print axioms Cryptopals.BreakRepeatingXor.xor_mask_preserves_difference
#print axioms Cryptopals.BreakRepeatingXor.byteDistance_comm
#print axioms Cryptopals.BreakRepeatingXor.byteDistance_self
#print axioms Cryptopals.BreakRepeatingXor.byteDistance_bound
#print axioms Cryptopals.BreakRepeatingXor.byteDistance_mask
#print axioms Cryptopals.BreakRepeatingXor.distance_comm
#print axioms Cryptopals.BreakRepeatingXor.distance_self
#print axioms Cryptopals.BreakRepeatingXor.distance_bound
#print axioms Cryptopals.BreakRepeatingXor.hammingDistance_rejects_unequal
#print axioms Cryptopals.BreakRepeatingXor.distance_mask
#print axioms Cryptopals.BreakRepeatingXor.challenge6_distance
#print axioms Cryptopals.BreakRepeatingXor.transpose_xor
#print axioms Cryptopals.BreakRepeatingXor.transpose_interleave
#print axioms Cryptopals.BreakRepeatingXor.normalization_denominator_positive
#print axioms Cryptopals.BreakRepeatingXor.normalizedDistance_lt_iff_cross
#print axioms Cryptopals.AES128.xor_shuffle
#print axioms Cryptopals.AES128.xor_cancel
#print axioms Cryptopals.AES128.xtime_xor
#print axioms Cryptopals.AES128.invMixColumn_mixColumn
#print axioms Cryptopals.AES128.invSbox_sbox
#print axioms Cryptopals.AES128.column_apply
#print axioms Cryptopals.AES128.applyColumns_inverse
#print axioms Cryptopals.AES128.invMixColumns_mixColumns
#print axioms Cryptopals.AES128.invSubBytes_subBytes
#print axioms Cryptopals.AES128.invShiftRows_shiftRows
#print axioms Cryptopals.AES128.addRoundKey_twice
#print axioms Cryptopals.AES128.invRound_round
#print axioms Cryptopals.AES128.invRounds_rounds
#print axioms Cryptopals.AES128.expandKeys_length
#print axioms Cryptopals.AES128.schedule_length
#print axioms Cryptopals.AES128.invFinalRound_finalRound
#print axioms Cryptopals.AES128.decrypt_encrypt
#print axioms Cryptopals.AES128.encrypt_injective
#print axioms Cryptopals.AES128.fips197_encrypt
#print axioms Cryptopals.AES128.fips197_decrypt
#print axioms Cryptopals.ECB.decrypt_encrypt
#print axioms Cryptopals.ECB.encrypt_length
#print axioms Cryptopals.ECB.decrypt_length
#print axioms Cryptopals.ECB.same_blocks_same_ciphertext
#print axioms Cryptopals.ECB.ciphertext_equal_iff_plaintext_equal
#print axioms Cryptopals.ECB.fips197_ecb_vector
#print axioms Cryptopals.DetectECB.collisionPairs_zero_iff_nodup
#print axioms Cryptopals.DetectECB.detects_exactly_repetition
#print axioms Cryptopals.DetectECB.count_map_injective
#print axioms Cryptopals.DetectECB.collisionPairs_map_injective
#print axioms Cryptopals.DetectECB.aes_ecb_preserves_collision_pairs
#print axioms Cryptopals.DetectECB.rejects_partial_block
#print axioms Cryptopals.DetectECB.challenge8_collision_count
#print axioms Cryptopals.Set1Entry.hex_conversion_lossless
#print axioms Cryptopals.Set1Entry.hex_conversion_rejection_iff
#print axioms Cryptopals.Set1Entry.fixed_xor_formatted
#print axioms Cryptopals.Set1Entry.fixed_xor_formatted_lossless
#print axioms Cryptopals.Set1Entry.fixed_xor_formatted_inverse
#print axioms Cryptopals.Set1Entry.fixed_xor_formatted_rejects
#print axioms Cryptopals.Set1Entry.recovered_integer_score_maximal
#print axioms Cryptopals.Set1Entry.recovered_mean_score_maximal
#print axioms Cryptopals.Set1Entry.detect_lines_whole
#print axioms Cryptopals.Set1Entry.detect_lines_rejection_iff
#print axioms Cryptopals.Set1Entry.detect_lines_recovers_unique
