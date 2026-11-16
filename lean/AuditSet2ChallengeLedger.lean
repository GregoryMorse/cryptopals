import EcbOracleDiscovery
import Set2ChallengeLedger
import Solution2_9
import Solution2_10
import Solution2_11
import Solution2_12
import Solution2_13
import Solution2_14
import Solution2_15
import Solution2_16

-- Solution2_9
#print axioms Cryptopals.PKCS7.paddingCount_bounds
#print axioms Cryptopals.PKCS7.paddingCount_fits_byte
#print axioms Cryptopals.PKCS7.padded_length
#print axioms Cryptopals.PKCS7.padded_aligned
#print axioms Cryptopals.PKCS7.full_block_padding
#print axioms Cryptopals.PKCS7.padded_suffix
#print axioms Cryptopals.PKCS7.rejects_invalid_size
#print axioms Cryptopals.PKCS7.challenge9_correct

-- Solution2_10
#print axioms Cryptopals.CBC.xorBlock_twice
#print axioms Cryptopals.CBC.xorBlock_comm
#print axioms Cryptopals.CBC.xorBlock_assoc
#print axioms Cryptopals.CBC.decrypt_encrypt
#print axioms Cryptopals.CBC.encrypt_length
#print axioms Cryptopals.CBC.decrypt_length
#print axioms Cryptopals.CBC.nist_cbc_vector
#print axioms Cryptopals.CBC.nist_cbc_decrypt

-- Solution2_11
#print axioms Cryptopals.ModeDetection.probe_blocks_inside
#print axioms Cryptopals.ModeDetection.second_probe_blocks_inside
#print axioms Cryptopals.ModeDetection.oracle_probe_block_eq_aligned
#print axioms Cryptopals.ModeDetection.block4_is_mixed
#print axioms Cryptopals.ModeDetection.blocks1_to3_are_a
#print axioms Cryptopals.ModeDetection.blocks5_to7_are_b
#print axioms Cryptopals.ModeDetection.mixedBlock_ne_bBlock
#print axioms Cryptopals.ModeDetection.ecb_boundary_detector_accepts
#print axioms Cryptopals.ModeDetection.ecb_repeated_blocks_detected
#print axioms Cryptopals.ModeDetection.ecb_two_distinct_runs
#print axioms Cryptopals.ModeDetection.cbc_equal_consecutive_implies_previous
#print axioms Cryptopals.ModeDetection.cbc_boundary_detector_rejects
#print axioms Cryptopals.ModeDetection.ecb_detector_correct
#print axioms Cryptopals.ModeDetection.oracle_ecb_detector_correct
#print axioms Cryptopals.ModeDetection.cbc_detector_no_false_positive
#print axioms Cryptopals.ModeDetection.xorBlock_self
#print axioms Cryptopals.ModeDetection.cbc_can_repeat

-- Solution2_12
#print axioms Cryptopals.SuffixAttack.candidate_injective
#print axioms Cryptopals.SuffixAttack.lookup_recovers
#print axioms Cryptopals.SuffixAttack.aes_recovers_every_byte
#print axioms Cryptopals.SuffixAttack.batched_ecb_dictionary
#print axioms Cryptopals.SuffixAttack.length_growth
#print axioms Cryptopals.SuffixAttack.no_earlier_growth
#print axioms Cryptopals.SuffixAttack.suffix_length_exact
#print axioms Cryptopals.SuffixAttack.actual_target_block
#print axioms Cryptopals.SuffixAttack.target_after_prefix
#print axioms Cryptopals.SuffixAttack.actual_target_matches_oracle
#print axioms Cryptopals.SuffixAttack.recovery_preserves_prefix
#print axioms Cryptopals.SuffixAttack.complete_suffix_recovery

-- Solution2_13
#print axioms Cryptopals.ProfileAttack.sanitized_no_metacharacters
#print axioms Cryptopals.ProfileAttack.forged_blocks_decrypt
#print axioms Cryptopals.ProfileAttack.chosen_profile_layout
#print axioms Cryptopals.ProfileAttack.forge_admin_for_every_key

-- Solution2_14
#print axioms Cryptopals.PrefixAttack.alignment_bounded
#print axioms Cryptopals.PrefixAttack.alignment_exact
#print axioms Cryptopals.PrefixAttack.alignment_unique
#print axioms Cryptopals.PrefixAttack.alignment_scan_returns_exact_padding
#print axioms Cryptopals.PrefixAttack.prefix_length_from_probe
#print axioms Cryptopals.PrefixAttack.normalized_oracle
#print axioms Cryptopals.PrefixAttack.different_markers
#print axioms Cryptopals.PrefixAttack.marker_byte_difference_iff
#print axioms Cryptopals.PrefixAttack.marker_block_difference_iff
#print axioms Cryptopals.PrefixAttack.marker_cipher_block_difference_iff
#print axioms Cryptopals.PrefixAttack.marker_interval_intersects_block
#print axioms Cryptopals.PrefixAttack.marker_cipher_block_difference_range
#print axioms Cryptopals.PrefixAttack.marker_cipher_difference_indices
#print axioms Cryptopals.PrefixAttack.marker_cipher_first_difference
#print axioms Cryptopals.PrefixAttack.marker_cipher_fourth_equal_iff_aligned
#print axioms Cryptopals.PrefixAttack.fourth_probe_block_exists
#print axioms Cryptopals.PrefixAttack.observed_alignment_scan_exact
#print axioms Cryptopals.PrefixAttack.discovered_prefix_exact
#print axioms Cryptopals.PrefixAttack.aligned_marker_blocks
#print axioms Cryptopals.PrefixAttack.aligned_marker_ciphertexts_differ
#print axioms Cryptopals.PrefixAttack.markers_agree_before_run
#print axioms Cryptopals.PrefixAttack.markers_agree_after_run
#print axioms Cryptopals.PrefixAttack.marker_triple_detects_exact_prefix
#print axioms Cryptopals.PrefixAttack.marker_triple_exists

-- Solution2_15
#print axioms Cryptopals.PaddingValidation.unpad_pad
#print axioms Cryptopals.PaddingValidation.rejects_empty
#print axioms Cryptopals.PaddingValidation.rejects_unaligned
#print axioms Cryptopals.PaddingValidation.accepted_suffix
#print axioms Cryptopals.PaddingValidation.challenge15_valid
#print axioms Cryptopals.PaddingValidation.challenge15_bad_count
#print axioms Cryptopals.PaddingValidation.challenge15_bad_suffix

-- Solution2_16
#print axioms Cryptopals.BitflipAttack.previous_ciphertext_delta
#print axioms Cryptopals.BitflipAttack.chosen_plaintext_forgery
#print axioms Cryptopals.BitflipAttack.third_block_unaffected
#print axioms Cryptopals.BitflipAttack.quoted_byte_clean
#print axioms Cryptopals.BitflipAttack.quoted_has_no_metacharacters
#print axioms Cryptopals.BitflipAttack.forged_admin_marker

#print axioms Cryptopals.EcbOracleDiscovery.length_growth_exact
#print axioms Cryptopals.EcbOracleDiscovery.discovered_sizes_exact
#print axioms Cryptopals.EcbOracleDiscovery.complete_observed_suffix
#print axioms Cryptopals.EcbOracleDiscovery.fourth_block_inbounds
#print axioms Cryptopals.EcbOracleDiscovery.first_difference_exact
#print axioms Cryptopals.EcbOracleDiscovery.observed_probe_exact
#print axioms Cryptopals.EcbOracleDiscovery.observed_prefix_exact
#print axioms Cryptopals.EcbOracleDiscovery.dictionary_after_prefix
#print axioms Cryptopals.EcbOracleDiscovery.padded_prefix_length
#print axioms Cryptopals.EcbOracleDiscovery.complete_observed_prefixed
#print axioms Cryptopals.Set2ChallengeLedger.no_bad_9
#print axioms Cryptopals.Set2ChallengeLedger.no_bad_10
#print axioms Cryptopals.Set2ChallengeLedger.no_bad_11
#print axioms Cryptopals.Set2ChallengeLedger.no_bad_12
#print axioms Cryptopals.Set2ChallengeLedger.no_bad_13
#print axioms Cryptopals.Set2ChallengeLedger.no_bad_14
#print axioms Cryptopals.Set2ChallengeLedger.strict_padding_iff
#print axioms Cryptopals.Set2ChallengeLedger.no_bad_15
#print axioms Cryptopals.Set2ChallengeLedger.no_bad_16
