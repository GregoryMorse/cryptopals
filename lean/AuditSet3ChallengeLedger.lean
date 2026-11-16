import PaddingOracleQueryBound
import MTCloneObservation
import FiniteSearch
import PaddingOracleEntry
import CTRTableRecovery
import TokenUniformBound
import Set3ChallengeLedger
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

#print axioms Cryptopals.PaddingOracleQueryBound.raw_matches_length
#print axioms Cryptopals.PaddingOracleQueryBound.position_queries_bound
#print axioms Cryptopals.PaddingOracleQueryBound.partial_block_queries_bound
#print axioms Cryptopals.PaddingOracleQueryBound.complete_block_queries_bound
#print axioms Cryptopals.PaddingOracleQueryBound.block_recovery_with_queries
#print axioms Cryptopals.PaddingOracleQueryBound.cbc_queries_bound
#print axioms Cryptopals.PaddingOracleQueryBound.cbc_recovery_with_queries
#print axioms Cryptopals.PaddingOracleQueryBound.keys_nodup
#print axioms Cryptopals.PaddingOracleQueryBound.filter_singleton
#print axioms Cryptopals.PaddingOracleQueryBound.confirmed_matches_exact
#print axioms Cryptopals.PaddingOracleQueryBound.collected_intermediate_exact
#print axioms Cryptopals.MTCloneObservation.states_advance
#print axioms Cryptopals.MTCloneObservation.output_at
#print axioms Cryptopals.MTCloneObservation.retained_history
#print axioms Cryptopals.MTCloneObservation.captured_state_at
#print axioms Cryptopals.MTCloneObservation.observations_are_capture
#print axioms Cryptopals.MTCloneObservation.clone_actual_observations
#print axioms Cryptopals.MTCloneObservation.outputs_split
#print axioms Cryptopals.MTCloneObservation.clone_predicts_after_observation
#print axioms Cryptopals.PaddingOracleEntry.xor_flip
#print axioms Cryptopals.PaddingOracleEntry.trial_matches_model
#print axioms Cryptopals.PaddingOracleEntry.one_matches_model
#print axioms Cryptopals.PaddingOracleEntry.remaining_matches_model
#print axioms Cryptopals.PaddingOracleEntry.complete_oracle_block
#print axioms Cryptopals.PaddingOracleEntry.complete_oracle_cbc
#print axioms Cryptopals.PaddingOracleEntry.complete_framed_message
#print axioms Cryptopals.PaddingOracleEntry.search_queries_bound
#print axioms Cryptopals.PaddingOracleEntry.byte_queries_bound
#print axioms Cryptopals.PaddingOracleEntry.remaining_queries_bound
#print axioms Cryptopals.PaddingOracleEntry.complete_query_budget
#print axioms Cryptopals.CTRTableRecovery.row_within_width
#print axioms Cryptopals.CTRTableRecovery.column_membership
#print axioms Cryptopals.CTRTableRecovery.stream_at
#print axioms Cryptopals.CTRTableRecovery.crib_derives_true_mask
#print axioms Cryptopals.CTRTableRecovery.all_cribs_derive
#print axioms Cryptopals.CTRTableRecovery.true_constraints_consistent
#print axioms Cryptopals.CTRTableRecovery.inferred_mask_length
#print axioms Cryptopals.CTRTableRecovery.chosen_mask_correct
#print axioms Cryptopals.CTRTableRecovery.inferred_mask_correct
#print axioms Cryptopals.CTRTableRecovery.derive_all_rejection_iff
#print axioms Cryptopals.CTRTableRecovery.derived_constraint_count
#print axioms Cryptopals.CTRTableRecovery.recover_rejection_iff
#print axioms Cryptopals.CTRTableRecovery.column_length_bound
#print axioms Cryptopals.CTRTableRecovery.successful_output_shape
#print axioms Cryptopals.CTRTableRecovery.finite_column_candidate_slots
#print axioms Cryptopals.CTRTableRecovery.streams_agree_on_data
#print axioms Cryptopals.CTRTableRecovery.restore_complete_rows
#print axioms Cryptopals.CTRTableRecovery.complete_ragged_recovery
#print axioms Cryptopals.CTRTableRecovery.common_width_bound
#print axioms Cryptopals.CTRTableRecovery.common_width_encryption
#print axioms Cryptopals.CTRTableRecovery.truncated_row_width
#print axioms Cryptopals.CTRTableRecovery.truncate_encrypts
#print axioms Cryptopals.CTRTableRecovery.complete_common_recovery
#print axioms Cryptopals.TokenUniformBound.sample_bytes_length
#print axioms Cryptopals.TokenUniformBound.sample_bytes_injective
#print axioms Cryptopals.TokenUniformBound.token_vector_bytes
#print axioms Cryptopals.TokenUniformBound.detector_accepts_iff
#print axioms Cryptopals.TokenUniformBound.uniform_sample_space
#print axioms Cryptopals.TokenUniformBound.false_positive_count_bound
#print axioms Cryptopals.TokenUniformBound.finite_uniform_failure_bound
#print axioms Cryptopals.TokenUniformBound.engineering_32_bytes
#print axioms Cryptopals.TokenUniformBound.engineering_18_bytes
#print axioms Cryptopals.TokenUniformBound.legacy_17_union_bound_insufficient
#print axioms Cryptopals.TokenUniformBound.legacy_16_union_bound_insufficient
#print axioms Cryptopals.TokenUniformBound.mixed_source_engineering_bound
#print axioms Cryptopals.Set3ChallengeLedger.no_bad_17
#print axioms Cryptopals.Set3ChallengeLedger.no_bad_18
#print axioms Cryptopals.Set3ChallengeLedger.no_bad_19
#print axioms Cryptopals.Set3ChallengeLedger.no_bad_20
#print axioms Cryptopals.Set3ChallengeLedger.no_bad_21
#print axioms Cryptopals.Set3ChallengeLedger.no_bad_22
#print axioms Cryptopals.Set3ChallengeLedger.unique_timestamp_readout
#print axioms Cryptopals.Set3ChallengeLedger.timestamp_candidate_count
#print axioms Cryptopals.Set3ChallengeLedger.timestamp_result_bound
#print axioms Cryptopals.Set3ChallengeLedger.no_bad_23
#print axioms Cryptopals.Set3ChallengeLedger.token_candidates_iff
#print axioms Cryptopals.Set3ChallengeLedger.no_bad_24_det
#print axioms Cryptopals.Set3ChallengeLedger.complete_16bit_candidate_bound
#print axioms Cryptopals.Set3ChallengeLedger.recent_token_never_missed
#print axioms Cryptopals.Set3ChallengeLedger.whole_negative24_exact
#print axioms Cryptopals.Set3ChallengeLedger.whole_24_engineering
#print axioms Cryptopals.Set3ChallengeLedger.whole_24_mixture_engineering
