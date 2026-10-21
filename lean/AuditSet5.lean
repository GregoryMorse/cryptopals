import Solution5_33
import Solution5_34
import Solution5_35
import Solution5_36
import Solution5_37
import Solution5_38
import Solution5_39
import RSAProductPrime
import Solution5_40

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

-- IntegerRoots
#print axioms Cryptopals.IntegerRoots.between_bounds
#print axioms Cryptopals.IntegerRoots.cube_root_bounds
#print axioms Cryptopals.IntegerRoots.exact_cube
#print axioms Cryptopals.IntegerRoots.erratum_unreduced_root
#print axioms Cryptopals.IntegerRoots.adjacent_cubes

-- Solution5_33
#print axioms Cryptopals.DiffieHellman.agreement
#print axioms Cryptopals.DiffieHellman.shared_exponent
#print axioms Cryptopals.DiffieHellman.public_value_bounded
#print axioms Cryptopals.DiffieHellman.small_vector

-- Solution5_34
#print axioms Cryptopals.PublicKeyMITM.injected_modulus_secret
#print axioms Cryptopals.PublicKeyMITM.both_participants_zero
#print axioms Cryptopals.PublicKeyMITM.attacker_derives_key
#print axioms Cryptopals.PublicKeyMITM.validation_rejects_modulus
#print axioms Cryptopals.PublicKeyMITM.positive_exponent_is_necessary

-- Solution5_35
#print axioms Cryptopals.GeneratorMITM.minus_one_square
#print axioms Cryptopals.GeneratorMITM.involution_even
#print axioms Cryptopals.GeneratorMITM.involution_odd
#print axioms Cryptopals.GeneratorMITM.minus_one_even
#print axioms Cryptopals.GeneratorMITM.minus_one_odd
#print axioms Cryptopals.GeneratorMITM.negotiated_one
#print axioms Cryptopals.GeneratorMITM.negotiated_modulus
#print axioms Cryptopals.GeneratorMITM.chosen_public_one
#print axioms Cryptopals.GeneratorMITM.rejects_degenerate_generators
#print axioms Cryptopals.GeneratorMITM.all_parity_cases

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

-- Solution5_39
#print axioms Cryptopals.RSA.extended_gcd_correct
#print axioms Cryptopals.RSA.inverse_correct
#print axioms Cryptopals.RSA.inverse_bounds
#print axioms Cryptopals.RSA.inverse_vector
#print axioms Cryptopals.RSA.negative_bezout_coefficient
#print axioms Cryptopals.RSA.repeat_period
#print axioms Cryptopals.RSA.roundtrip
#print axioms Cryptopals.RSA.small_period_certificate
#print axioms Cryptopals.RSA.small_rsa_all_residues
#print axioms Cryptopals.RSA.nonunit_examples

-- General two-prime RSA, including nonunit messages
#print axioms Cryptopals.RSA.prime_period
#print axioms Cryptopals.RSA.prime_product_period
#print axioms Cryptopals.RSA.prime_product_certificate
#print axioms Cryptopals.RSA.rsa_all_residues
#print axioms Cryptopals.RSA.computed_inverse_relation
#print axioms Cryptopals.RSA.computed_rsa_roundtrip
#print axioms Cryptopals.RSA.teaching_key_all_residues
#print axioms Cryptopals.RSA.decode_leading_zeros
#print axioms Cryptopals.RSA.encode_fixed_value
#print axioms Cryptopals.RSA.encode_fixed_length

-- Solution5_40
#print axioms Cryptopals.RSABroadcast.inverse_nat_correct
#print axioms Cryptopals.RSABroadcast.raw_residue_first
#print axioms Cryptopals.RSABroadcast.raw_residue_second
#print axioms Cryptopals.RSABroadcast.raw_residue_third
#print axioms Cryptopals.RSABroadcast.crt_residues
#print axioms Cryptopals.RSABroadcast.crt_bounded
#print axioms Cryptopals.RSABroadcast.residues_unique
#print axioms Cryptopals.RSABroadcast.reconstruct
#print axioms Cryptopals.RSABroadcast.message_cube_bounded
#print axioms Cryptopals.RSABroadcast.recover_broadcast
#print axioms Cryptopals.RSABroadcast.official_reduction_erratum
