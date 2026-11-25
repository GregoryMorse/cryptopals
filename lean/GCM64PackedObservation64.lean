import GCM64RankRefinement

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

namespace Cryptopals.GCM64PackedObservation64

open GF128Rabin GCM64CandidateEffect GCM64PackedDependency GCM64RankRefinement

/-- Each manually packed parity output equals its field-linear output. -/
theorem packed_effect_cell (actual : GF128Bit.Word) (tweak : Nat) (output : Fin 32) :
    keyEffect tweak (wordToField actual) output =
      ((GCMLengthExtension.manualPackedDot 2176
        (candidateEquation output actual.toNat) tweak : Nat) : ZMod 2) :=
  (key_effect_word tweak actual output).trans
    (packed_tweak_manual_dot_effect tweak actual output).symm

/-- All thirty-two manually packed parities vanish exactly when the
    field-linear effect vanishes, for every word and every tweak. -/
theorem packed_effect_iff (actual : GF128Bit.Word) (tweak : Nat) :
    (∀ output : Fin 32,
      ((GCMLengthExtension.manualPackedDot 2176
        (candidateEquation output actual.toNat) tweak : Nat) : ZMod 2) = 0) ↔
      keyEffect tweak (wordToField actual) = 0 := by
  constructor
  · intro zero
    funext output
    exact (packed_effect_cell actual tweak output).trans (zero output)
  · intro zero output
    exact (packed_effect_cell actual tweak output).symm.trans (congrFun zero output)

end Cryptopals.GCM64PackedObservation64
