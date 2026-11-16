import MerkleDamgard
import Solution4_28
import Solution4_29
import Solution4_30
import LengthExtensionEntry

-- MerkleDamgard
#print axioms Cryptopals.MerkleDamgard.glue_length
#print axioms Cryptopals.MerkleDamgard.glue_length_bounds
#print axioms Cryptopals.MerkleDamgard.padded_length_aligned
#print axioms Cryptopals.MerkleDamgard.padding_starts_with_marker
#print axioms Cryptopals.MerkleDamgard.boundary_55
#print axioms Cryptopals.MerkleDamgard.boundary_56
#print axioms Cryptopals.MerkleDamgard.sha1_length_abc
#print axioms Cryptopals.MerkleDamgard.md4_length_abc
#print axioms Cryptopals.MerkleDamgard.continue_blocks
#print axioms Cryptopals.MerkleDamgard.length_extension
#print axioms Cryptopals.MerkleDamgard.words_big_endian
#print axioms Cryptopals.MerkleDamgard.words_little_endian
#print axioms Cryptopals.MerkleDamgard.blocks_append_aligned
#print axioms Cryptopals.MerkleDamgard.continuation_bytes
#print axioms Cryptopals.MerkleDamgard.forged_bytes_continue

-- Solution4_28
#print axioms Cryptopals.SHA1.expansion_length
#print axioms Cryptopals.SHA1.continuation
#print axioms Cryptopals.SHA1.prefix_mac_definition
#print axioms Cryptopals.SHA1.abc_known_answer
#print axioms Cryptopals.SHA1.keyed_tamper_changes_tag

-- Solution4_29
#print axioms Cryptopals.SHA1Extension.forgery_equation
#print axioms Cryptopals.SHA1Extension.successful_guess_included
#print axioms Cryptopals.SHA1Extension.returned_forgery_accepted
#print axioms Cryptopals.SHA1Extension.guessed_prefix_alignment
#print axioms Cryptopals.SHA1Extension.actual_prefix_mac_extension

-- Solution4_30
#print axioms Cryptopals.MD4.continuation
#print axioms Cryptopals.MD4.forgery_equation
#print axioms Cryptopals.MD4.guessed_prefix_alignment
#print axioms Cryptopals.MD4.actual_prefix_mac_extension
#print axioms Cryptopals.MD4.abc_known_answer
#print axioms Cryptopals.MD4.keyed_tamper_changes_tag

-- LengthExtensionEntry
#print axioms Cryptopals.LengthExtensionEntry.choose_sound
#print axioms Cryptopals.LengthExtensionEntry.choose_complete
#print axioms Cryptopals.LengthExtensionEntry.choose_none_iff
#print axioms Cryptopals.LengthExtensionEntry.finite_query_cap
#print axioms Cryptopals.LengthExtensionEntry.returned_candidate_constructed
#print axioms Cryptopals.LengthExtensionEntry.in_range_accepted_search_returns
#print axioms Cryptopals.LengthExtensionEntry.search_query_cap
#print axioms Cryptopals.LengthExtensionEntry.payload_bounds
#print axioms Cryptopals.LengthExtensionEntry.payload_is_new
#print axioms Cryptopals.LengthExtensionEntry.guessed_processed_alignment
#print axioms Cryptopals.LengthExtensionEntry.continuation_work_cap
#print axioms Cryptopals.LengthExtensionEntry.total_continuation_work_cap
#print axioms Cryptopals.LengthExtensionEntry.sha1_true_length_tag
#print axioms Cryptopals.LengthExtensionEntry.md4_true_length_tag
#print axioms Cryptopals.LengthExtensionEntry.sha1_complete
#print axioms Cryptopals.LengthExtensionEntry.md4_complete
#print axioms Cryptopals.LengthExtensionEntry.sha1_returned_full_result
#print axioms Cryptopals.LengthExtensionEntry.md4_returned_full_result
#print axioms Cryptopals.LengthExtensionEntry.sha1_finite_queries
#print axioms Cryptopals.LengthExtensionEntry.md4_finite_queries
