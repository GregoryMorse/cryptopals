import SEAControllerMatchScan

set_option autoImplicit false

/-! The SEA hosts count candidate products before constructing the
two CRT lists. These are list lengths, including duplicate residues. -/
namespace Cryptopals.SEAControllerCombinationLengths

open SEAControllerCombinationList SEAControllerMatchScan

def candidateCount (group : List SEAControllerFallback.Observation) : Nat :=
  group.foldl (fun count observation => count * observation.candidates.length) 1

theorem extend_length (modulus ell inverse : Int)
    (values candidates : List Int) :
    (extend modulus ell inverse values candidates).length =
      values.length * candidates.length := by
  induction values with
  | nil => simp [extend]
  | cons value rest ih =>
      calc
        (extend modulus ell inverse (value :: rest) candidates).length =
            candidates.length +
              (extend modulus ell inverse rest candidates).length := by
          simp [extend]
        _ = (value :: rest).length * candidates.length := by
          rw [ih]
          simp [Nat.succ_mul, Nat.add_comm]

theorem combinations_length (inverse : Int → Int → Int)
    (group : List SEAControllerFallback.Observation)
    (modulus : Int) (values : List Int) :
    (combinations inverse group modulus values).2.length =
      group.foldl (fun count observation =>
        count * observation.candidates.length) values.length := by
  induction group generalizing modulus values with
  | nil => simp [combinations]
  | cons observation rest ih =>
      simp only [combinations, List.foldl_cons]
      rw [ih, extend_length]

theorem source_combinations_length (inverse : Int → Int → Int)
    (group : List SEAControllerFallback.Observation) :
    (combinations inverse group 1 [0]).2.length = candidateCount group := by
  simpa [candidateCount] using combinations_length inverse group 1 [0]

theorem left_representatives_length
    (values : List Int) (trace modulus rightMod inverse leftMod : Int) :
    (leftRepresentatives values trace modulus rightMod inverse leftMod).length =
      values.length := by
  simp [leftRepresentatives]

theorem right_representatives_length
    (values : List Int) (trace modulus leftMod inverse rightMod : Int) :
    (rightRepresentatives values trace modulus leftMod inverse rightMod).length =
      2 * values.length := by
  induction values with
  | nil => simp [rightRepresentatives]
  | cons value rest ih =>
      simp [rightRepresentatives]; omega

theorem source_precheck_eq_representative_lengths
    (inverse : Int → Int → Int)
    (leftGroup rightGroup : List SEAControllerFallback.Observation)
    (trace modulus leftInverse rightInverse : Int) :
    candidateCount leftGroup + 2 * candidateCount rightGroup =
      (leftRepresentatives
        (combinations inverse leftGroup 1 [0]).2 trace modulus
        (combinations inverse rightGroup 1 [0]).1 leftInverse
        (combinations inverse leftGroup 1 [0]).1).length +
      (rightRepresentatives
        (combinations inverse rightGroup 1 [0]).2 trace modulus
        (combinations inverse leftGroup 1 [0]).1 rightInverse
        (combinations inverse rightGroup 1 [0]).1).length := by
  rw [left_representatives_length, right_representatives_length,
    source_combinations_length, source_combinations_length]

end Cryptopals.SEAControllerCombinationLengths
