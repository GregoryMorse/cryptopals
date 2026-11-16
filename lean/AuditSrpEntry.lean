import ModularArithmetic
import SHA256
import Solution5_36
import Solution5_37
import Solution5_38
import FiniteSearch
import SrpEntry

-- ModularArithmetic
#print axioms Cryptopals.ModularArithmetic.powMod_eq
#print axioms Cryptopals.ModularArithmetic.powMod_bound
#print axioms Cryptopals.ModularArithmetic.reduced_base
#print axioms Cryptopals.ModularArithmetic.nested_power
#print axioms Cryptopals.ModularArithmetic.power_add
#print axioms Cryptopals.ModularArithmetic.product_power
#print axioms Cryptopals.ModularArithmetic.zero_positive_power
#print axioms Cryptopals.ModularArithmetic.modulus_positive_power
#print axioms Cryptopals.ModularArithmetic.multiple_positive_power
#print axioms Cryptopals.ModularArithmetic.one_power

-- SHA256
#print axioms Cryptopals.SHA256.expansion_length
#print axioms Cryptopals.SHA256.hash_length
#print axioms Cryptopals.SHA256.hmac_length
#print axioms Cryptopals.SHA256.abc_known_answer
#print axioms Cryptopals.SHA256.rfc4231_case1

-- Solution5_36
#print axioms Cryptopals.SRP.subtraction_cancels
#print axioms Cryptopals.SRP.removes_verifier_term
#print axioms Cryptopals.SRP.server_secret_exponent
#print axioms Cryptopals.SRP.agreement
#print axioms Cryptopals.SRP.proof_agreement
#print axioms Cryptopals.SRP.decodeInteger_append_digit
#print axioms Cryptopals.SRP.decode_encode_integer
#print axioms Cryptopals.SRP.concrete_proof_agreement
#print axioms Cryptopals.SRP.consumes_failed_attempt
#print axioms Cryptopals.SRP.rejects_replay
#print axioms Cryptopals.SRP.small_vector

-- Solution5_37
#print axioms Cryptopals.ZeroKeySRP.multiple_secret_zero
#print axioms Cryptopals.ZeroKeySRP.password_free_proof
#print axioms Cryptopals.ZeroKeySRP.concrete_password_free_proof
#print axioms Cryptopals.ZeroKeySRP.hardened_rejects_multiples
#print axioms Cryptopals.ZeroKeySRP.squared_modulus_is_a_multiple

-- Solution5_38
#print axioms Cryptopals.DictionarySRP.correct_guess_reconstructs
#print axioms Cryptopals.DictionarySRP.chosen_one_simplifies
#print axioms Cryptopals.DictionarySRP.returned_guesses_match
#print axioms Cryptopals.DictionarySRP.password_in_dictionary_found
#print axioms Cryptopals.DictionarySRP.concrete_password_found
#print axioms Cryptopals.DictionarySRP.concrete_returned_matches
#print axioms Cryptopals.DictionarySRP.collisions_retained

-- FiniteSearch
#print axioms Cryptopals.FiniteSearch.mem_matching
#print axioms Cryptopals.FiniteSearch.matching_sound
#print axioms Cryptopals.FiniteSearch.matching_complete
#print axioms Cryptopals.FiniteSearch.first_match_sound
#print axioms Cryptopals.FiniteSearch.unique_first_match

-- SrpEntry
#print axioms Cryptopals.SrpEntry.honest_proofs_equal
#print axioms Cryptopals.SrpEntry.honest_once_accepted
#print axioms Cryptopals.SrpEntry.no_bad_36
#print axioms Cryptopals.SrpEntry.no_bad_37
#print axioms Cryptopals.SrpEntry.concrete_dictionary_iff
#print axioms Cryptopals.SrpEntry.concrete_dictionary_length
#print axioms Cryptopals.SrpEntry.concrete_dictionary_nonempty
#print axioms Cryptopals.SrpEntry.unique_dictionary_readout
#print axioms Cryptopals.SrpEntry.dictionary_word_work
#print axioms Cryptopals.SrpEntry.dictionary_total_work
#print axioms Cryptopals.SrpEntry.no_bad_38
