import Solution1_2

/-! Concrete MT19937-32 constants, initialization and its rolling recurrence.
The model does not assert the period or cryptographic unpredictability. -/
namespace Cryptopals.MersenneTwister
abbrev Word := BitVec 32
abbrev Window := Vector Word 624

def temper (value : Word) : Word :=
  let value := value ^^^ (value >>> 11)
  let value := value ^^^ ((value <<< 7) &&& 0x9d2c5680)
  let value := value ^^^ ((value <<< 15) &&& 0xefc60000)
  value ^^^ (value >>> 18)

def seedWord (seed : Word) : Nat → Word
  | 0 => seed
  | index + 1 =>
      let previous := seedWord seed index
      1812433253 * (previous ^^^ (previous >>> 30)) + BitVec.ofNat 32 (index + 1)

def seedWords (seed : Word) (count : Nat) : List Word :=
  List.ofFn fun index : Fin (count + 1) => seedWord seed index.val

theorem seedWords_length (seed : Word) (count : Nat) :
    (seedWords seed count).length = count + 1 := by simp [seedWords]

def seeded (seed : Word) : Window :=
  Vector.ofFn fun index => seedWord seed index.val

theorem seeded_first (seed : Word) : (seeded seed)[0] = seed := by
  simp [seeded, seedWord]

theorem seeded_recurrence (seed : Word) (index : Fin 623) :
    (seeded seed)[index.val + 1] =
      1812433253 * ((seeded seed)[index.val] ^^^
        ((seeded seed)[index.val] >>> 30)) +
        BitVec.ofNat 32 (index.val + 1) := by
  simp [seeded, seedWord]

def recurrence (state : Window) : Word :=
  let combined := (state[0] &&& 0x80000000) ||| (state[1] &&& 0x7fffffff)
  state[397] ^^^ (combined >>> 1) ^^^
    (if combined.getLsbD 0 then 0x9908b0df else 0)

def advance (state : Window) : Window :=
  Vector.ofFn fun index =>
    if bound : index.val < 623 then state[index.val + 1] else recurrence state

def outputs (state : Window) : Nat → List Word
  | 0 => []
  | count + 1 => temper (recurrence state) :: outputs (advance state) count

theorem outputs_length (state : Window) (count : Nat) :
    (outputs state count).length = count := by
  induction count generalizing state with
  | zero => rfl
  | succ count ih => simp [outputs, ih]

theorem advance_last (state : Window) : (advance state)[623] = recurrence state := by
  simp [advance]

theorem advance_retains_history (state : Window) (index : Fin 623) :
    (advance state)[index.val] = state[index.val + 1] := by
  simp [advance, index.isLt]

theorem next_output (state : Window) :
    outputs state 1 = [temper (recurrence state)] := rfl

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem reference_first : outputs (seeded 5489) 1 = [3499211612] := by decide +kernel

def run : IO Unit :=
  IO.println s!"MT19937 reference first word: {(outputs (seeded 5489) 1).headD 0 |>.toNat}"

end Cryptopals.MersenneTwister
