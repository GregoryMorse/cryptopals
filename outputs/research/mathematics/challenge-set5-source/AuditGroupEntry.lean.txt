import ModularArithmetic
import Solution5_33
import Solution5_34
import Solution5_35
import GroupEntry
import GroupFailureLedger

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

-- GroupEntry
#print axioms Cryptopals.GroupEntry.counted_value
#print axioms Cryptopals.GroupEntry.counted_work_le_rounds
#print axioms Cryptopals.GroupEntry.positive_rounds
#print axioms Cryptopals.GroupEntry.rounds_logarithmic
#print axioms Cryptopals.GroupEntry.multiplication_cap
#print axioms Cryptopals.GroupEntry.exchange_agrees
#print axioms Cryptopals.GroupEntry.derived_outputs_agree
#print axioms Cryptopals.GroupEntry.exchange_work_cap
#print axioms Cryptopals.GroupEntry.candidate_count
#print axioms Cryptopals.GroupEntry.candidates_zero
#print axioms Cryptopals.GroupEntry.candidates_one
#print axioms Cryptopals.GroupEntry.candidates_minus_one
#print axioms Cryptopals.GroupEntry.zero_residue_power
#print axioms Cryptopals.GroupEntry.one_residue_power
#print axioms Cryptopals.GroupEntry.minus_one_residue_power
#print axioms Cryptopals.GroupEntry.power_in_candidates
#print axioms Cryptopals.GroupEntry.candidate_has_exponent
#print axioms Cryptopals.GroupEntry.candidates_exact
#print axioms Cryptopals.GroupEntry.product_even_iff
#print axioms Cryptopals.GroupEntry.read_value_from_observations
#print axioms Cryptopals.GroupEntry.public_readout_complete
#print axioms Cryptopals.GroupEntry.public_readout_sound
#print axioms Cryptopals.GroupEntry.unsupported_rejected
#print axioms Cryptopals.GroupEntry.malformed_public_rejected
#print axioms Cryptopals.GroupEntry.recovered_value_bounded
#print axioms Cryptopals.GroupEntry.public_derived_value

-- GroupFailureLedger
#print axioms Cryptopals.GroupFailureLedger.counted_exchange_values
#print axioms Cryptopals.GroupFailureLedger.no_bad_33
#print axioms Cryptopals.GroupFailureLedger.injected_derived_pair
#print axioms Cryptopals.GroupFailureLedger.injected_zero_exponent_boundary
#print axioms Cryptopals.GroupFailureLedger.no_bad_34
#print axioms Cryptopals.GroupFailureLedger.one_sided_complete_candidates
#print axioms Cryptopals.GroupFailureLedger.forced_one_derived
#print axioms Cryptopals.GroupFailureLedger.no_bad_35
