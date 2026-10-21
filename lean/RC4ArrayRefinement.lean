import RC4Core

/-! Source-shaped RC4 state updates: a mutable byte table is represented
    extensionally as a function. The two assignments of a swap and the
    byte-modulo KSA/PRGA arithmetic can then be compared with `RC4Core`. -/
namespace Cryptopals.RC4ArrayRefinement

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key
abbrev Table := Byte → Byte

/-- The source's `& 255` is exactly reduction to a byte, at every
    intermediate KSA and PRGA addition. -/
theorem mask_byte (value : Nat) :
    Fin.ofNat 256 (value &&& 255) = Fin.ofNat 256 value := by
  change Fin.ofNat 256 (value &&& 2 ^ 8 - 1) = Fin.ofNat 256 value
  rw [Nat.and_two_pow_sub_one_eq_mod]
  apply Fin.eq_of_val_eq
  simp

theorem masked_three_byte_sum (first second third : Byte) :
    Fin.ofNat 256 ((first.val + second.val + third.val) &&& 255) =
      first + second + third := by
  rw [mask_byte]
  apply Fin.eq_of_val_eq
  simp [Fin.ofNat, Fin.add_def, Nat.add_mod]

theorem masked_two_byte_sum (first second : Byte) :
    Fin.ofNat 256 ((first.val + second.val) &&& 255) =
      first + second := by
  rw [mask_byte]
  apply Fin.eq_of_val_eq
  simp [Fin.ofNat, Fin.add_def, Nat.add_mod]

theorem masked_increment (value : Byte) :
    Fin.ofNat 256 ((value.val + 1) &&& 255) = value + 1 := by
  rw [mask_byte]
  apply Fin.eq_of_val_eq
  simp [Fin.ofNat, Fin.add_def, Nat.add_mod]

theorem ksa_sum_fits_int32 (j stateByte keyByte : Byte) :
    j.val + stateByte.val + keyByte.val ≤ 765 := by
  have hj := j.isLt
  have hs := stateByte.isLt
  have hk := keyByte.isLt
  omega

theorem prga_sum_fits_int32 (first second : Byte) :
    first.val + second.val ≤ 510 := by
  have hf := first.isLt
  have hs := second.isLt
  omega

def swapTable (table : Table) (left right : Byte) : Table :=
  fun index =>
    if index = left then table right
    else if index = right then table left
    else table index

theorem swap_table_eq_core (table : Equiv.Perm Byte)
    (left right : Byte) :
    swapTable table left right = RC4Core.swapEntries table left right := by
  funext index
  by_cases hleft : index = left
  · subst index
    simp [swapTable, RC4Core.swapEntries]
  · by_cases hright : index = right
    · subst index
      simp [swapTable, RC4Core.swapEntries, hleft]
    · simp [swapTable, RC4Core.swapEntries, hleft, hright,
        Equiv.swap_apply_of_ne_of_ne hleft hright]

def schedule (key : Key) : Nat → Byte × Table
  | 0 => (0, fun index => index)
  | rounds + 1 =>
      let (j, table) := schedule key rounds
      let i := Fin.ofNat 256 rounds
      let nextJ := Fin.ofNat 256
        ((j.val + (table i).val + (key (Fin.ofNat 16 rounds)).val) &&& 255)
      (nextJ, swapTable table i nextJ)

theorem schedule_eq_core (key : Key) (rounds : Nat) :
    (schedule key rounds).1 = (RC4Core.keySchedule key rounds).1 ∧
      (schedule key rounds).2 = (RC4Core.keySchedule key rounds).2 := by
  induction rounds with
  | zero => simp [schedule, RC4Core.keySchedule, Function.id_def]
  | succ rounds ih =>
      rcases ih with ⟨hj, ht⟩
      simp [schedule, RC4Core.keySchedule, hj, ht,
        masked_three_byte_sum, swap_table_eq_core]

structure ArrayState where
  i : Byte
  j : Byte
  table : Table

def initial (key : Key) : ArrayState :=
  { i := 0, j := 0, table := (schedule key 256).2 }

def step (state : ArrayState) : ArrayState × Byte :=
  let nextI := Fin.ofNat 256 ((state.i.val + 1) &&& 255)
  let nextJ := Fin.ofNat 256
    ((state.j.val + (state.table nextI).val) &&& 255)
  let table := swapTable state.table nextI nextJ
  let outputIndex := Fin.ofNat 256
    (((table nextI).val + (table nextJ).val) &&& 255)
  let output := table outputIndex
  ({ i := nextI, j := nextJ, table }, output)

def represents (array : ArrayState) (core : RC4Core.State) : Prop :=
  array.i = core.i ∧ array.j = core.j ∧ array.table = core.permutation

theorem initial_represents (key : Key) :
    represents (initial key) (RC4Core.initialState key) := by
  simp [represents, initial, RC4Core.initialState,
    (schedule_eq_core key 256).2]

theorem step_refines (array : ArrayState) (core : RC4Core.State)
    (h : represents array core) :
    represents (step array).1 (RC4Core.step core).1 ∧
      (step array).2 = (RC4Core.step core).2 := by
  rcases h with ⟨hi, hj, ht⟩
  simp [step, RC4Core.step, represents, hi, hj, ht,
    masked_increment, masked_two_byte_sum, swap_table_eq_core]

def advance : ArrayState → Nat → ArrayState
  | state, 0 => state
  | state, rounds + 1 => advance (step state).1 rounds

theorem advance_refines (array : ArrayState) (core : RC4Core.State)
    (h : represents array core) (rounds : Nat) :
    represents (advance array rounds) (RC4Core.advance core rounds) := by
  induction rounds generalizing array core with
  | zero => simpa [advance, RC4Core.advance] using h
  | succ rounds ih =>
      simpa only [advance, RC4Core.advance] using
        ih (step array).1 (RC4Core.step core).1 (step_refines array core h).1

def keyByte (key : Key) (position : Nat) : Byte :=
  (step (advance (initial key) position)).2

theorem key_byte_eq_core (key : Key) (position : Nat) :
    keyByte key position = RC4Core.keyByte key position := by
  unfold keyByte RC4Core.keyByte
  exact (step_refines _ _
    (advance_refines _ _ (initial_represents key) position)).2

def encryptByte (key : Key) (position : Nat) (plaintext : Byte) : Byte :=
  plaintext ^^^ keyByte key position

theorem encrypt_byte_eq_core (key : Key) (position : Nat)
    (plaintext : Byte) :
    encryptByte key position plaintext = RC4Core.encryptByte key position plaintext := by
  simp [encryptByte, RC4Core.encryptByte, key_byte_eq_core]

end Cryptopals.RC4ArrayRefinement
