import Solution3_17
import Solution3_18
import Solution3_19
import Solution3_20
import Solution3_21
import Solution3_22
import Solution3_23
import Solution3_24

-- FiniteSearch
#print axioms Cryptopals.FiniteSearch.mem_matching
#print axioms Cryptopals.FiniteSearch.matching_sound
#print axioms Cryptopals.FiniteSearch.matching_complete
#print axioms Cryptopals.FiniteSearch.first_match_sound
#print axioms Cryptopals.FiniteSearch.unique_first_match

-- Solution3_17
#print axioms Cryptopals.PaddingOracle.flip_keeps_last
#print axioms Cryptopals.PaddingOracle.xor_one_ne
#print axioms Cryptopals.PaddingOracle.longer_padding_rejected_after_flip
#print axioms Cryptopals.PaddingOracle.one_byte_padding_valid
#print axioms Cryptopals.PaddingOracle.confirmation_iff_one
#print axioms Cryptopals.PaddingOracle.matching_guess_iff
#print axioms Cryptopals.PaddingOracle.correct_guess_searched
#print axioms Cryptopals.PaddingOracle.recovered_intermediate
#print axioms Cryptopals.PaddingOracle.recovered_cbc_plaintext
#print axioms Cryptopals.PaddingOracle.paddingByte_toNat
#print axioms Cryptopals.PaddingOracle.prepared_last
#print axioms Cryptopals.PaddingOracle.valid_prepared_iff
#print axioms Cryptopals.PaddingOracle.query_plaintext
#print axioms Cryptopals.PaddingOracle.valid_query_iff
#print axioms Cryptopals.PaddingOracle.confirmed_last_query_iff
#print axioms Cryptopals.PaddingOracle.firstAccepted_unique
#print axioms Cryptopals.PaddingOracle.oracle_accept_iff
#print axioms Cryptopals.PaddingOracle.oracle_search_recovers_guess
#print axioms Cryptopals.PaddingOracle.recover_one_exact
#print axioms Cryptopals.PaddingOracle.recover_remaining_correct
#print axioms Cryptopals.PaddingOracle.complete_block_recovery
#print axioms Cryptopals.PaddingOracle.recover_cbc_exact
#print axioms Cryptopals.PaddingOracle.recover_generated_cbc

-- Solution3_18
#print axioms Cryptopals.CTR.applyStream_length
#print axioms Cryptopals.CTR.applyStream_twice
#print axioms Cryptopals.CTR.applyStream_append
#print axioms Cryptopals.CTR.counter_zero
#print axioms Cryptopals.CTR.counter_one_layout
#print axioms Cryptopals.CTR.nonce_one_layout
#print axioms Cryptopals.CTR.counter_nonce_byte
#print axioms Cryptopals.CTR.counter_count_byte
#print axioms Cryptopals.CTR.crypt_twice
#print axioms Cryptopals.CTR.crypt_length
#print axioms Cryptopals.CTR.crypt_chunking
#print axioms Cryptopals.CTR.counter_does_not_wrap
#print axioms Cryptopals.CTR.every_selected_counter_does_not_wrap

-- Solution3_19
#print axioms Cryptopals.CTRSubstitution.reused_stream_cancels
#print axioms Cryptopals.CTRSubstitution.crib_recovers_stream
#print axioms Cryptopals.CTRSubstitution.crib_decrypts_other_record
#print axioms Cryptopals.CTRSubstitution.crib_decrypts_other_record_list
#print axioms Cryptopals.CTRSubstitution.estimate_optimal
#print axioms Cryptopals.CTRSubstitution.estimate_recovers_unique

-- Solution3_20
#print axioms Cryptopals.CTRStatistics.applyStream_getD
#print axioms Cryptopals.CTRStatistics.transpose_reduces_to_single_byte
#print axioms Cryptopals.CTRStatistics.recover_common_column_if_unique
#print axioms Cryptopals.CTRStatistics.truncate_to_common_width
#print axioms Cryptopals.CTRStatistics.applyStream_take
#print axioms Cryptopals.CTRStatistics.ciphertext_truncation

-- Solution3_21
#print axioms Cryptopals.MersenneTwister.seedWords_length
#print axioms Cryptopals.MersenneTwister.seeded_first
#print axioms Cryptopals.MersenneTwister.seeded_recurrence
#print axioms Cryptopals.MersenneTwister.outputs_length
#print axioms Cryptopals.MersenneTwister.advance_last
#print axioms Cryptopals.MersenneTwister.advance_retains_history
#print axioms Cryptopals.MersenneTwister.next_output
#print axioms Cryptopals.MersenneTwister.reference_first

-- Solution3_22
#print axioms Cryptopals.TimestampSeed.candidate_bounds
#print axioms Cryptopals.TimestampSeed.recovered_seed_iff
#print axioms Cryptopals.TimestampSeed.timestamp_search_complete
#print axioms Cryptopals.TimestampSeed.timestamp_search_sound
#print axioms Cryptopals.TimestampSeed.colliding_seeds_both_reported
#print axioms Cryptopals.TimestampSeed.one_output_cannot_identify_both
#print axioms Cryptopals.TimestampSeed.simulated_delays_in_window

-- Solution3_23
#print axioms Cryptopals.MTClone.right_linear
#print axioms Cryptopals.MTClone.and_xor
#print axioms Cryptopals.MTClone.left_linear
#print axioms Cryptopals.MTClone.right_high_zero
#print axioms Cryptopals.MTClone.left_low_zero
#print axioms Cryptopals.MTClone.right_nilpotent
#print axioms Cryptopals.MTClone.left_nilpotent
#print axioms Cryptopals.MTClone.undo_linear_step
#print axioms Cryptopals.MTClone.undo_right_inverse
#print axioms Cryptopals.MTClone.undo_left_inverse
#print axioms Cryptopals.MTClone.untemper_temper
#print axioms Cryptopals.MTClone.clone_capture
#print axioms Cryptopals.MTClone.clone_predicts_future

-- Solution3_24
#print axioms Cryptopals.MTStream.crypt_twice
#print axioms Cryptopals.MTStream.crypt_length
#print axioms Cryptopals.MTStream.every_16bit_seed_searched
#print axioms Cryptopals.MTStream.seed_space_size
#print axioms Cryptopals.MTStream.true_seed_matches
#print axioms Cryptopals.MTStream.known_suffix_search_complete
#print axioms Cryptopals.MTStream.returned_seed_matches_suffix
#print axioms Cryptopals.MTStream.recovered_seed_iff_suffix_matches
#print axioms Cryptopals.MTStream.colliding_seeds_both_reported
#print axioms Cryptopals.MTStream.unique_seed_recovered_first
#print axioms Cryptopals.MTStream.token_length
#print axioms Cryptopals.MTStream.recent_token_detected
#print axioms Cryptopals.MTStream.token_detection_sound
