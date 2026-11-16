import Solution4_25
import Solution4_26
import Solution4_27
import StreamEditEntry
import IVKeyEntry

-- Solution4_25
#print axioms Cryptopals.CTREdit.zero_edit_recovers
#print axioms Cryptopals.CTREdit.zero_edit_same_length
#print axioms Cryptopals.CTREdit.arbitrary_aes_key_recovery
#print axioms Cryptopals.CTREdit.edit_chunk_alignment

-- Solution4_26
#print axioms Cryptopals.CTRBitflip.forged_byte_decrypts
#print axioms Cryptopals.CTRBitflip.chosen_bytes_decrypt
#print axioms Cryptopals.CTRBitflip.quoting_removes_metacharacters
#print axioms Cryptopals.CTRBitflip.same_position_only

-- Solution4_27
#print axioms Cryptopals.IVKey.recover_key_equation
#print axioms Cryptopals.IVKey.forged_cbc_recovers
#print axioms Cryptopals.IVKey.final_plaintext_preserved
#print axioms Cryptopals.IVKey.high_bit_flip_forces_error

-- StreamEditEntry
#print axioms Cryptopals.StreamEditEntry.applyStream_take
#print axioms Cryptopals.StreamEditEntry.applyStream_drop
#print axioms Cryptopals.StreamEditEntry.zeroWindow_model
#print axioms Cryptopals.StreamEditEntry.recovery_queries_bound
#print axioms Cryptopals.StreamEditEntry.recoverFuel_correct
#print axioms Cryptopals.StreamEditEntry.complete_chunked_recovery
#print axioms Cryptopals.StreamEditEntry.complete_recovery_queries
#print axioms Cryptopals.StreamEditEntry.forgeWindow_correct
#print axioms Cryptopals.StreamEditEntry.forgeWindow_length
#print axioms Cryptopals.StreamEditEntry.complete_same_position_change

-- IVKeyEntry
#print axioms Cryptopals.IVKeyEntry.at_most_two_queries
#print axioms Cryptopals.IVKeyEntry.pair_recovers
#print axioms Cryptopals.IVKeyEntry.final_block_independent
#print axioms Cryptopals.IVKeyEntry.original_padding_preserved
#print axioms Cryptopals.IVKeyEntry.first_three_survive_unpadding
#print axioms Cryptopals.IVKeyEntry.third_high_bit_forced
#print axioms Cryptopals.IVKeyEntry.complete_two_query_recovery
