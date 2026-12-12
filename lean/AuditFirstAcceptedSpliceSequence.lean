import FirstAcceptedSpliceSequence

set_option autoImplicit false
set_option Elab.async false

#check Cryptopals.FirstAcceptedVariableSplice.consume_remaining_eq_drop
#print axioms Cryptopals.FirstAcceptedVariableSplice.consume_remaining_eq_drop
#check Cryptopals.FirstAcceptedVariableSplice.splice_first_good
#print axioms Cryptopals.FirstAcceptedVariableSplice.splice_first_good
#check Cryptopals.FirstAcceptedVariableSplice.splice_residual
#print axioms Cryptopals.FirstAcceptedVariableSplice.splice_residual
#check Cryptopals.FirstAcceptedVariableSplice.spliceEquiv
#print axioms Cryptopals.FirstAcceptedVariableSplice.spliceEquiv
#check Cryptopals.FirstAcceptedVariableSplice.uniform_splice_pair
#print axioms Cryptopals.FirstAcceptedVariableSplice.uniform_splice_pair
#check Cryptopals.FirstAcceptedSpliceSequence.stepEquiv
#print axioms Cryptopals.FirstAcceptedSpliceSequence.stepEquiv
#check Cryptopals.FirstAcceptedSpliceSequence.sequenceEquiv
#print axioms Cryptopals.FirstAcceptedSpliceSequence.sequenceEquiv
#check Cryptopals.FirstAcceptedSpliceSequence.boundedSequenceEquiv
#print axioms Cryptopals.FirstAcceptedSpliceSequence.boundedSequenceEquiv
#check Cryptopals.FirstAcceptedSpliceSequence.uniform_bounded_sequence
#print axioms Cryptopals.FirstAcceptedSpliceSequence.uniform_bounded_sequence

#synth Fintype (List.Vector (Fin 2) 2)
#synth Fintype (Cryptopals.FirstAcceptedSpliceSequence.Tape (Fin 2) 4)
#synth Fintype (Cryptopals.FirstAcceptedSpliceSequence.Block (Fin 2) 2)
#synth Fintype (List.Vector (Cryptopals.FirstAcceptedSpliceSequence.Block (Fin 2) 2) 2)
#synth Fintype (Cryptopals.FirstAcceptedSpliceSequence.SourceSequence (Fin 2) 2 4 2)
#synth Fintype (Cryptopals.FirstAcceptedSpliceSequence.TableSequence (Fin 2) 2 4 2)
